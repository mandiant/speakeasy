# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

from __future__ import annotations

import argparse
import json
import logging
import multiprocessing as mp
import multiprocessing.synchronize
import os
import shlex
import sys
import threading
import time

from rich.console import Console
from rich.logging import RichHandler

from speakeasy import Speakeasy
from speakeasy.cli_config import (
    add_config_cli_arguments,
    get_active_config,
    get_config_cli_field_specs,
    parse_cli_offset,
    parse_cli_port,
)
from speakeasy.config import SpeakeasyConfig
from speakeasy.version import __version__

# setup_logging configures only the "speakeasy" logger. With "python -m speakeasy.cli", __name__ is "__main__"
# (or "__mp_main__" in the child process), so the logger name cannot come from __name__.
logger = logging.getLogger("speakeasy.cli")

CHILD_EXIT_GRACE = 5
# Seconds that the child has for its start and the load of the input, which limits.total_time does not count.
CHILD_START_GRACE = 10
# The wait for a result checks at this interval if the child still runs. A child sends its result before it
# exits, so a short wait after its exit gets the result.
CHILD_POLL_INTERVAL = 0.1

ChildResult = tuple[str | None, str | None]


def setup_logging(verbose: bool) -> None:
    root = logging.getLogger("speakeasy")
    root.handlers.clear()
    handler: logging.Handler
    if sys.stderr.isatty():
        handler = RichHandler(console=Console(stderr=True), show_path=False, show_time=False, show_level=False)
    else:
        # Rich wraps and pads at 80 columns when it cannot get the terminal width, so a pipe or a file gets
        # one record split over many lines.
        handler = logging.StreamHandler()
    root.addHandler(handler)
    root.setLevel(logging.DEBUG if verbose else logging.INFO)


def emulate_binary(
    exit_event,
    fpath,
    cfg,
    argv,
    do_raw,
    arch="",
    dropped_files_path="",
    raw_offset=0x0,
    entry_point=None,
    gdb_port=None,
    gdb_host="127.0.0.1",
    auto_mount=True,
) -> ChildResult:
    report = None
    error = None
    se = None
    try:
        se = Speakeasy(
            config=cfg,
            argv=argv,
            exit_event=exit_event,
            gdb_port=gdb_port,
            gdb_host=gdb_host,
            auto_mount=auto_mount,
        )
        if do_raw:
            sc_addr = se.load_shellcode(fpath, arch)
            se.run_shellcode(sc_addr, offset=raw_offset or 0)
        else:
            module = se.load_module(fpath)
            se.run_module(module, entry_point=entry_point)
    except Exception as err:
        logger.debug("emulation failed", exc_info=True)
        error = str(err) or type(err).__name__
    finally:
        if se is not None and se.has_emulator:
            try:
                report = se.get_json_report()
            except Exception as err:
                logger.debug("report generation failed", exc_info=True)
                error = error or f"failed to build the report: {err or type(err).__name__}"

        if dropped_files_path and se is not None and se.has_emulator:
            try:
                save_dropped_files(se, dropped_files_path)
            except Exception as err:
                logger.debug("dropped files archive failed", exc_info=True)
                error = add_error(error, f"failed to write the dropped files archive: {err or type(err).__name__}")

    return report, error


def get_thread_exit_event(exit_event: multiprocessing.synchronize.Event) -> threading.Event:
    """
    Get a ``threading.Event`` that a daemon thread sets when ``exit_event`` is set.

    The code and memory hooks check the exit event for each call. ``is_set`` of a multiprocessing event
    takes and releases a semaphore, which makes a run with these hooks several times slower. ``is_set``
    of a threading event only reads a flag.
    """
    thread_event = threading.Event()

    def forward() -> None:
        exit_event.wait()
        thread_event.set()

    threading.Thread(target=forward, name="speakeasy-exit-event", daemon=True).start()
    return thread_event


def emulate_binary_in_child(
    q: mp.Queue[ChildResult], verbose: bool, exit_event: multiprocessing.synchronize.Event, *args, **kwargs
) -> None:
    setup_logging(verbose)
    q.put(emulate_binary(get_thread_exit_event(exit_event), *args, **kwargs))


def save_dropped_files(se: Speakeasy, path: str) -> None:
    data = se.create_file_archive()
    if data:
        logger.info("* Saving dropped files archive to %s", path)
        with open(path, "wb") as f:
            f.write(data)
    else:
        logger.info("* No dropped files found")


def add_error(error: str | None, message: str) -> str:
    return f"{error}; {message}" if error else message


def validate_output_path(path: str) -> None:
    """
    Check that the CLI can create or replace the file at ``path``, so that a bad path fails before the emulation.

    Raises:
        ValueError: ``path`` is a directory, or its directory does not exist or is not writable.
    """
    if os.path.isdir(path):
        raise ValueError("path is a directory")
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        raise ValueError(f"directory does not exist: {directory}")
    if not os.access(directory, os.W_OK) or (os.path.exists(path) and not os.access(path, os.W_OK)):
        raise ValueError("permission denied")


def get_child_result(q: mp.Queue[ChildResult], p: mp.Process, wait: float) -> ChildResult | None:
    deadline = time.monotonic() + wait
    while True:
        try:
            return q.get(timeout=max(min(deadline - time.monotonic(), CHILD_POLL_INTERVAL), 0.01))
        except mp.queues.Empty:  # type: ignore[attr-defined]
            if not p.is_alive():
                try:
                    return q.get(timeout=CHILD_POLL_INTERVAL)
                except mp.queues.Empty:  # type: ignore[attr-defined]
                    return None
            if time.monotonic() >= deadline:
                return None


def wait_for_child(q: mp.Queue[ChildResult], p: mp.Process, evt, wall_limit) -> ChildResult:
    """
    Wait for the result of the emulation process and stop it after ``wall_limit`` seconds.

    A child that exits or stops without a result gives an error.
    """
    result = None
    start_time = time.time()
    while True:
        if wall_limit and wall_limit < (time.time() - start_time):
            evt.set()
            logger.error("* Child process timeout reached after %d seconds", wall_limit)
            result = get_child_result(q, p, CHILD_EXIT_GRACE)
            break
        try:
            result = get_child_result(q, p, 1)
            if result is not None or not p.is_alive():
                break
        except KeyboardInterrupt:
            evt.set()
            logger.error("\n* User exited")
            result = get_child_result(q, p, CHILD_EXIT_GRACE)
            break

    if result is None:
        p.join(CHILD_EXIT_GRACE)
        if p.is_alive():
            p.terminate()
    p.join()

    if result is None:
        return None, f"emulation process exited with code {p.exitcode} and sent no report"
    return result


def run_main(parser: argparse.ArgumentParser, args: argparse.Namespace, config_specs) -> str | None:
    target = args.target
    output = args.output
    dropped_files_path = args.dropped_files_path
    config_path = args.config
    do_raw = args.do_raw
    raw_offset = args.raw_offset
    entry_point = args.entry_point
    arch = args.arch
    try:
        argv = shlex.split(args.argv) if args.argv else []
    except ValueError as err:
        parser.error(f"Invalid --argv: {err}")
    verbose = args.verbose
    gdb_port = args.gdb_port if args.gdb else None
    gdb_host = args.gdb_host
    auto_mount = not args.no_auto_mount

    setup_logging(verbose)

    if args.gdb and not args.no_mp:
        args.no_mp = True
        logger.info("--gdb requires --no-mp mode; enabling automatically")
    user_cfg = {}
    if config_path:
        if os.path.isdir(config_path):
            parser.error(f"Config file is a directory: {config_path}")
        if not os.path.isfile(config_path):
            parser.error(f"Config file not found: {config_path}")
        try:
            with open(config_path) as f:
                user_cfg = json.load(f)
        except json.JSONDecodeError as err:
            parser.error(
                f"Config file is not valid JSON: {config_path}: line {err.lineno} column {err.colno}: {err.msg}"
            )
        except (OSError, UnicodeDecodeError) as err:
            parser.error(f"Cannot read config file: {config_path}: {err}")

    if do_raw and not arch:
        parser.error("--raw needs --arch")

    try:
        validated = get_active_config(user_cfg, args.volumes, args, config_specs)
    except Exception as err:
        parser.error(f"Invalid active configuration: {err}")
    if argv and validated.process.command_line is not None:
        parser.error("--argv conflicts with process.command_line (--process-command-line): set only one")

    active_cfg = validated.model_dump(mode="python")
    # The CLI limit stops a child process that hangs in Python code, so it must not stop the child before the
    # emulator limits do. limits.per_run_time applies to each run and the queue can hold any number of runs, so only
    # limits.total_time bounds all runs. When it is 0, the CLI does not stop the child.
    total_time = validated.limits.total_time
    wall_limit = total_time + CHILD_START_GRACE if total_time else 0

    if target and not os.path.isfile(target):
        parser.error(f"Target file not found: {target}")

    if not target:
        parser.error("No target file supplied")

    for flag, path in (("--output", output), ("--dropped-files-path", dropped_files_path)):
        if path:
            try:
                validate_output_path(path)
            except ValueError as err:
                parser.error(f"cannot write {flag} {path}: {err}")

    if args.no_mp:
        # Only wait_for_child sets the exit event, to stop a child process.
        result = emulate_binary(
            None,
            target,
            active_cfg,
            argv,
            do_raw,
            arch,
            dropped_files_path,
            raw_offset=raw_offset,
            entry_point=entry_point,
            gdb_port=gdb_port,
            gdb_host=gdb_host,
            auto_mount=auto_mount,
        )
    else:
        evt = mp.Event()
        q: mp.Queue[ChildResult] = mp.Queue()
        p = mp.Process(
            target=emulate_binary_in_child,
            args=(
                q,
                verbose,
                evt,
                target,
                active_cfg,
                argv,
                do_raw,
                arch,
                dropped_files_path,
            ),
            kwargs={
                "raw_offset": raw_offset,
                "entry_point": entry_point,
                "gdb_port": gdb_port,
                "gdb_host": gdb_host,
                "auto_mount": auto_mount,
            },
        )
        p.start()
        result = wait_for_child(q, p, evt, wall_limit)

    logger.info("* Finished emulating")
    report, error = result

    if report and output:
        logger.info("* Saving emulation report to %s", output)
        try:
            with open(output, "w") as f:
                f.write(report)
        except OSError as err:
            logger.debug("report write failed", exc_info=True)
            error = add_error(error, f"failed to write the report: {err}")
    elif report:
        print(report)  # noqa: T201
        # A short write stays in the buffer, so flush here to raise inside the try block of main.
        sys.stdout.flush()

    return error


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Emulate a Windows binary with speakeasy", allow_abbrev=False, add_help=False
    )
    parser.add_argument("-h", "--help", action="help", help="Show this help message and exit")
    parser.add_argument(
        "-t", "--target", action="store", dest="target", metavar="PATH", required=False, help="Path of the input file"
    )
    parser.add_argument(
        "-o",
        "--output",
        action="store",
        dest="output",
        metavar="PATH",
        required=False,
        help="Path of the report file (default: write the report to stdout)",
    )
    parser.add_argument(
        "--argv",
        action="store",
        default="",
        dest="argv",
        metavar="ARGS",
        required=False,
        help="Command line arguments of the emulated process, as one quoted string "
        "(e.g. --argv=\"-log -path 'C:\\\\path with spaces\\\\'\")",
    )
    parser.add_argument(
        "-c",
        "--config",
        action="store",
        dest="config",
        metavar="PATH",
        required=False,
        help="Path of a JSON config file",
    )
    parser.add_argument(
        "--dump-default-config",
        action="store_true",
        dest="dump_default_config",
        required=False,
        help="Print the default config as JSON and exit",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        dest="do_raw",
        required=False,
        help="Emulate the input as shellcode, without PE parsing",
    )
    parser.add_argument(
        "--raw-offset",
        type=parse_cli_offset,
        default=0,
        required=False,
        dest="raw_offset",
        metavar="OFFSET",
        help="Offset in the shellcode at which emulation starts: decimal, or hex with 0x",
    )
    parser.add_argument(
        "--entry-point",
        type=parse_cli_offset,
        default=None,
        required=False,
        dest="entry_point",
        metavar="RVA",
        help="RVA at which emulation starts, in place of the entry point of the PE: decimal, or hex with 0x. "
        "Applies only to PE input.",
    )
    parser.add_argument(
        "--arch",
        action="store",
        dest="arch",
        type=str.lower,
        choices=["x86", "x64", "amd64"],
        required=False,
        help="Architecture of the shellcode. Required with --raw.",
    )
    parser.add_argument(
        "--dropped-files-path",
        action="store",
        dest="dropped_files_path",
        metavar="PATH",
        required=False,
        help="Path of a zip archive for the files that the sample writes, with a speakeasy_manifest.json",
    )
    parser.add_argument(
        "--no-mp",
        action="store_true",
        dest="no_mp",
        required=False,
        help="Run the emulation in the current process, in place of a child process",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        dest="verbose",
        required=False,
        help="Enable verbose (DEBUG) logging",
    )
    parser.add_argument(
        "--gdb",
        action="store_true",
        dest="gdb",
        required=False,
        help="Start a GDB server and wait for a client before the first instruction. Implies --no-mp.",
    )
    parser.add_argument(
        "--gdb-host",
        action="store",
        dest="gdb_host",
        metavar="HOST",
        default="127.0.0.1",
        required=False,
        help="Address on which the GDB server listens (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--gdb-port",
        action="store",
        dest="gdb_port",
        metavar="PORT",
        type=parse_cli_port,
        default=1234,
        required=False,
        help="Port on which the GDB server listens (default: 1234)",
    )
    parser.add_argument(
        "-V",
        "--volume",
        action="append",
        dest="volumes",
        metavar="HOST:GUEST",
        default=[],
        help="Map a host path into the emulated file system (host_path:guest_path). Can be given more than once.",
    )
    parser.add_argument(
        "--no-auto-mount",
        action="store_true",
        dest="no_auto_mount",
        required=False,
        help="Do not mount the files of the directory of the input into the emulated current directory",
    )
    parser.add_argument(
        "--version", action="version", version=f"speakeasy {__version__}", help="Show the version and exit"
    )

    config_specs = get_config_cli_field_specs()
    add_config_cli_arguments(parser, config_specs)

    args = parser.parse_args(argv)
    try:
        if args.dump_default_config:
            print(json.dumps(SpeakeasyConfig().model_dump(mode="json"), indent=4))  # noqa: T201
            # A short write stays in the buffer, so flush here to raise inside the try block.
            sys.stdout.flush()
            return
        error = run_main(parser, args, config_specs)
    except BrokenPipeError:
        # The reader closed stdout. Python flushes stdout again at exit, so point it at devnull to stop a second error.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
    if error:
        logger.error("error: %s", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
