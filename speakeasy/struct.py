# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

import ctypes as ct
import functools
from collections import OrderedDict
from collections.abc import MutableMapping
from ctypes import *  # noqa
from typing import Annotated, Any, get_args, get_origin, get_type_hints

CTYPE_BASES = (ct._SimpleCData, ct.Structure, ct.Union, ct.Array)


class EmuStructException(Exception):
    """``create_struct`` raises this exception when it cannot construct a struct."""


@functools.cache
def get_class_attribute_names(cls: type) -> frozenset[str]:
    return frozenset(dir(cls))


class Enum:
    """
    A C-style enum, with the constants as attributes.

    ``__setattr__`` and ``__getattr__`` let mypy accept any attribute name.
    """

    def __setattr__(self, name: str, value: Any) -> None:
        object.__setattr__(self, name, value)

    def __getattr__(self, name: str) -> Any:
        raise AttributeError(name)


class PtrMeta(type):
    """Metaclass that makes ``Ptr * n`` declare an array of ``n`` pointers."""

    def __mul__(self, mult):
        return tuple((self, mult))


class Ptr(metaclass=PtrMeta):
    """A pointer field type. ``create_struct`` gives the field the width of ``ptr_size``."""

    _points_to_ = None


class CMeta(type):
    """Metaclass that builds the ctypes struct after ``__init__``, and makes ``Struct * n`` declare an array."""

    @classmethod
    def __prepare__(metacls, name: str, bases: tuple[type, ...], /, **kwds: Any) -> MutableMapping[str, object]:
        return OrderedDict()

    def __new__(self, name, bases, classdict):
        classdict["__ordered__"] = [k for k in classdict.keys() if k not in ("__module__", "__qualname__")]
        return type.__new__(self, name, bases, classdict)

    def __call__(cls, *args, **kwargs):
        obj = type.__call__(cls, *args, **kwargs)
        obj.create_struct()
        return obj

    def __mul__(self, mult):
        return tuple((self, mult))


class EmuStruct(metaclass=CMeta):
    """
    A C struct built from ctypes fields.

    A subclass declares its fields at class level, in the order of the C struct:

        class UNICODE_STRING(EmuStruct):
            Length: Annotated[int, ct.c_uint16]
            MaximumLength: Annotated[int, ct.c_uint16]
            Buffer: Annotated[int, Ptr]

    A field that depends on ``ptr_size`` or on a constructor parameter has a class-level declaration with its
    Python type and no ``Annotated``. ``__init__`` gives its ctypes type with ``add_fields`` after the super call:

        class DISPLAY_DEVICE(EmuStruct):
            cb: Annotated[int, ct.c_uint32]
            DeviceName: bytes

            def __init__(self, ptr_size, width):
                super().__init__(ptr_size)
                self.add_fields(DeviceName=ct.c_uint8 * (32 * width))

    These fields come after the declared ones, so a field that comes after them also goes in ``add_fields``.

    A union has at most one nested struct member, because ``get_bytes`` writes each nested struct back into the
    union, and two of them overwrite each other. ``__init__`` assigns the other struct members as ctypes types
    (``self.Apc = KAPC(ptr_size).get_cstruct()``), and mypy gives these fields their ctypes type.
    """

    # ctypes compares struct types by identity when it assigns a struct to a field, so two types with the
    # same layout are not compatible. ``__struct_factory`` caches each type and reuses it for the same name and layout.
    __types__: dict[tuple, type] = {}

    # The cache of ``get_declared_fields``, by class.
    __declared__: dict[type, list[tuple[str, Any]]] = {}

    class FilteredStruct(ct.Structure):
        def __hash__(self):
            return hash(repr(self))

    def __init__(self, ptr_size=0, pack=0):
        attrs = self.__dict__
        attrs["__pack__"] = pack
        attrs["__struct__"] = None
        attrs["__fields__"] = []
        attrs["__ptrsize__"] = ptr_size
        attrs["__filtermap__"] = {}
        attrs.update(self.get_declared_fields())

    @classmethod
    def get_declared_fields(cls) -> list[tuple[str, Any]]:
        """
        Get the fields of the class-level declarations, with the fields of the base classes first.

        A field is ``Annotated`` with its type (``x: Annotated[int, ct.c_uint32]``), or is a nested struct
        (``x: UNICODE_STRING``). This method resolves the annotations at the first instance, so a field can
        name a struct that the module defines later.
        """
        fields = EmuStruct.__declared__.get(cls)
        if fields is None:
            fields = []
            for name, hint in get_type_hints(cls, include_extras=True).items():
                if get_origin(hint) is Annotated:
                    fields.append((name, get_args(hint)[1]))
                elif get_origin(hint) is None and isinstance(hint, type) and issubclass(hint, EmuStruct):
                    fields.append((name, hint))
            EmuStruct.__declared__[cls] = fields
        return fields

    def add_fields(self, **fields: Any) -> None:
        """
        Add fields at the end of the struct, in the order of the arguments.

        The ``__init__`` of a subclass calls this method for the fields whose ctypes type depends on ``ptr_size``
        or on a constructor parameter, and for the fields that come after them. If a field is also in the
        declared fields, for example a nested struct, this method moves the field to the end.
        """
        for name, ctype in fields.items():
            self.__dict__.pop(name, None)
            self.__dict__[name] = ctype

    def create_struct(self):
        """
        Build the ctypes struct from the field attributes in ``__dict__``.

        ctypes reads ``_fields_`` when it creates the class, so this method collects the fields first, and then
        ``__struct_factory`` creates the class.

        Raises:
            EmuStructException: if the constructor of a nested struct does not accept ``ptr_size``, or if a field
                has the name of a class attribute.
        """
        attrs = self.__dict__
        if attrs["__struct__"]:
            return

        fields = attrs["__fields__"]
        filtermap = attrs["__filtermap__"]
        ptr_field = self.get_ptr_field()
        for name, obj in attrs.items():
            if isinstance(obj, tuple):
                if len(obj) != 2 or not isinstance(obj[0], type):
                    continue
                _type, count = obj
                if issubclass(_type, EmuStruct):
                    array = [self._new_nested(_type) for _ in range(count)]
                    filtermap[name] = array
                    element = array[0] if array else self._new_nested(_type)
                    fields.append((name, type(element.__struct__) * count))
                elif issubclass(_type, Ptr):
                    fields.append((name, ptr_field * count))
            elif isinstance(obj, type):
                if issubclass(obj, CTYPE_BASES):
                    fields.append((name, obj))
                elif issubclass(obj, Ptr):
                    fields.append((name, ptr_field))
                elif issubclass(obj, EmuStruct) and obj.__name__ != type(self).__name__:
                    # ``__getattr__`` returns the nested EmuStruct from ``__filtermap__``, not its ctypes struct.
                    nested = self._new_nested(obj)
                    filtermap[name] = nested
                    fields.append((name, type(nested.__struct__)))
        self.__init_struct()
        # ``__getattr__`` reads a field from the ctypes struct only when ``__dict__`` and the class do not have the
        # name. So a field with the name of a class attribute would silently read the class attribute.
        class_names = get_class_attribute_names(type(self))
        for name, _ in fields:
            if name in class_names:
                raise EmuStructException(f"field {name!r} of {type(self).__name__} has the name of a class attribute")
            del attrs[name]

    def _new_nested(self, cls):
        """
        Create a nested struct with the ``ptr_size`` and ``pack`` of this struct.

        Raises:
            EmuStructException: if the constructor of ``cls`` does not accept ``ptr_size``.
        """
        attrs = self.__dict__
        try:
            return cls(attrs["__ptrsize__"], attrs["__pack__"])
        except TypeError:
            try:
                return cls(attrs["__ptrsize__"])
            except TypeError as e:
                raise EmuStructException(str(e)) from e

    def get_ptr_field(self):
        """Get the ctypes type for a pointer of ``ptr_size``."""
        if self.__ptrsize__ == 4:
            return ct.c_uint32
        if self.__ptrsize__ == 8:
            return ct.c_uint64
        return ct.c_void_p

    def get_pack(self):
        """
        Get ``pack`` if it is set, else twice ``ptr_size``, else 1.

        MSVC packs structs to 8 bytes on x86 and to 16 bytes on x64 by default.
        """
        if self.__pack__:
            return self.__pack__
        if self.__ptrsize__:
            return self.__ptrsize__ * 2
        return 1

    def _link_cstructs(self, obj):
        """Copy the ctypes struct of each nested EmuStruct into its field of the parent ctypes struct."""
        for fname, subobj in obj.__filtermap__.items():
            if isinstance(subobj, list):
                x = getattr(obj.__struct__, fname)

                for i in range(len(x)):
                    self._link_cstructs(subobj[i])
                    x[i] = subobj[i].__struct__

            elif isinstance(subobj, EmuStruct):
                self._link_cstructs(subobj)
                setattr(obj.__struct__, fname, subobj.__struct__)

    def get_bytes(self):
        """Get the bytes of the struct, with the current values of the nested structs."""
        self._link_cstructs(self)

        struct = self.__struct__
        return ct.string_at(ct.addressof(struct), ct.sizeof(struct))

    def sizeof(self):
        """Get the size of the C structure."""
        return ct.sizeof(self.__struct__)

    def _deep_cast(self, obj, bytez, offset):
        cstruct = type(obj.__struct__)
        obj.__struct__ = cstruct.from_buffer(bytearray(bytez[offset:]))
        for fn, _ in obj.__fields__:
            subobj = obj.__filtermap__.get(fn)
            if not subobj:
                continue
            field_offset = offset + getattr(cstruct, fn).offset
            if isinstance(subobj, list):
                for i, sso in enumerate(subobj):
                    self._deep_cast(sso, bytez, field_offset + i * sso.sizeof())
            else:
                self._deep_cast(subobj, bytez, field_offset)

    def cast(self, bytez):
        """Set the struct and its nested structs from ``bytez``."""
        self._deep_cast(self, bytez, 0)
        return self

    def get_cstruct(self):
        return self.__struct__.__class__

    def __struct_factory(self, name):
        """Get the ctypes struct type for ``__fields__``, from ``__types__`` if the layout is already there."""
        _type_name = f"ct{name}{self.__ptrsize__}"
        key = (_type_name, self.get_pack(), tuple(self.__fields__))
        _type = EmuStruct.__types__.get(key)
        if not _type:
            _type = type(
                _type_name,
                (self.__class__.FilteredStruct,),
                {
                    "_pack_": self.get_pack(),
                    "_layout_": "ms",
                    "_fields_": self.__fields__,
                    "_field_names_": frozenset(name for name, _ in self.__fields__),
                },
            )
            EmuStruct.__types__[key] = _type
        return _type

    def __init_struct(self):
        self.__struct__ = self.__struct_factory(self.__class__.__name__)()
        return self.__struct__

    def __setattr__(self, name, value):
        """
        Write the ctypes struct field if ``name`` is a field, else set a Python attribute.

        A bytes value overwrites the start of an array field.
        """
        struct = self.__dict__.get("__struct__")
        if struct is not None and name in struct._field_names_:
            if isinstance(value, bytes):
                barray = getattr(struct, name)
                barray[: len(value)] = value
                return
            setattr(struct, name, value)
            return
        super().__setattr__(name, value)

    def __getattr__(self, name):
        """
        Read the ctypes struct field if ``name`` is a field.

        For a nested struct or an array of structs, return the EmuStruct or the list in ``__filtermap__``.

        Raises:
            AttributeError: if ``name`` is not a field.
        """
        attrs = self.__dict__
        struct = attrs.get("__struct__")
        if struct is None or name not in struct._field_names_:
            raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")
        nested = attrs["__filtermap__"].get(name)
        if nested:
            return nested
        return getattr(struct, name)


class EmuUnion(EmuStruct, metaclass=CMeta):
    class FilteredStruct(ct.Union):
        def __hash__(self):
            return hash(repr(self))
