# Windows single-stream decompression for Recoll.

import os
from pathlib import Path
import subprocess
import sys

import rclexecm


FORMATS = {"gzip", "bzip2", "xz", "lzma", "z"}
CHUNK_SIZE = 64 * 1024


def decompress(helper, codec, source, directory, limit):
    # Derive the output name from the local source file, never archive metadata.
    stem = source.stem.rstrip(". ")
    if not stem or stem in (".", "..") or Path(stem).is_reserved():
        stem = "decompressed"
    output = directory / stem
    command = [helper, "e", "-so", "-bd", "-bso0", "-bsp0", "-bse0", "-y", "-spd"]
    if codec in FORMATS:
        command.append(f"-t{codec}")
    command.extend(("--", source))
    with output.open("xb") as target:
        try:
            with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL) as process:
                try:
                    remaining = limit
                    while chunk := process.stdout.read(min(CHUNK_SIZE, remaining + 1)):
                        if len(chunk) > remaining:
                            raise rclexecm.ExtractionLimit(f"decompressed output exceeds expanded-byte limit ({limit} bytes)")
                        target.write(chunk)
                        remaining -= len(chunk)
                    if process.wait():
                        raise ValueError(f"7-Zip returned exit status {process.returncode}")
                finally:
                    if process.poll() is None:
                        process.kill()
        except Exception:
            target.close()
            output.unlink()
            raise
    return output


def main(argv):
    if sys.platform != "win32" or len(argv) != 4:
        return 1
    codec, infile, outdir = argv[1:]
    filters = Path(__file__).resolve().parent
    helper = filters / "archive-tools" / "7za.exe"
    if not (filters / "python" / "python311._pth").is_file():
        # Preserve the externally provisioned helper on classic installations.
        helper = rclexecm.which("7z.exe")
    if not helper or not Path(helper).is_file():
        rclexecm.logmsg("RECFILTERROR HELPERNOTFOUND 7za.exe: Windows decompression", 2)
        return 2
    try:
        limit = int(os.environ.get("RECOLL_FILTER_MAXMEMBERKB", "50000")) * 1024
        limit = min(limit, int(os.environ.get("RECOLL_FILTER_BUDGETBYTES", str(limit))))
        if limit < 0:
            raise ValueError("invalid decompression size limit")
        # Older profiles pass 7z as the format and rely on automatic detection.
        source = Path(infile).resolve()
        if codec == "gzip" and source.suffix == ".Z":
            codec = "z"
        output = decompress(helper, codec, source, Path(outdir).resolve(), limit)
    except rclexecm.ExtractionLimit as err:
        message = f"RECFILTERROR LIMIT {err}"
        rclexecm.logmsg(message, 2)
        sys.stdout.buffer.write(message.encode("utf-8") + b"\n")
        return 4
    except (OSError, ValueError) as err:
        rclexecm.logmsg(f"7-Zip decompression failed: {err}", 2)
        return 4
    sys.stdout.buffer.write(output.as_posix().encode("utf-8") + b"\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
