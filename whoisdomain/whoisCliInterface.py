import logging
import os
import pathlib
import platform
import re
import shlex
import shutil
import subprocess
import time

from .context.dataContext import DataContext
from .context.parameterContext import ParameterContext
from .exceptions import (
    WhoisCommandFailedError,
    WhoisCommandTimeoutError,
)

log = logging.getLogger(__name__)


class WhoisCliInterface:
    # messages of the whois cli when the server refuses or drops the connection or cannot be reached;
    #   first match names the reason: refused on IPv4 wins over unreachable on IPv6 (S39)
    CONNECTION_ERRORS: tuple[str, ...] = (
        "connect: Connection refused",
        "fgets: Connection reset by peer",
        "connect: Network is unreachable",
    )
    # lines the whois cli prints itself: header before the answer, connect errors (e.g. IPv6 tried first)
    CLI_HEADER = re.compile(
        r"^\s*(Using server .*|Query string: .*|\[Querying .*\]|\[[\w.-]+\]|connect: .*|fgets: .*)\s*$",
        re.IGNORECASE,
    )

    @classmethod
    def _hasAnswer(cls, text: str) -> bool:
        return any(line.strip() and not cls.CLI_HEADER.match(line) for line in text.splitlines())

    def _specificOnNonWindowsPlatforms(self) -> None:
        self.IS_WINDOWS: bool = platform.system() == "Windows"
        self.STDBUF_OFF_CMD: list[str] = []
        if not self.IS_WINDOWS and shutil.which("stdbuf"):
            self.STDBUF_OFF_CMD = ["stdbuf", "-o0"]

    def __init__(
        self,
        pc: ParameterContext,
        dc: DataContext,
    ):
        self.dc = dc
        self.pc = pc
        self.partialAfterTimeout: bool = False

    @classmethod
    def _tryInstallMissingWhoisOnWindows(cls) -> None:
        # Windows 'whois' command wrapper.
        # https://docs.microsoft.com/en-us/sysinternals/downloads/whois

        folder = pathlib.Path.cwd()
        rr = r"copy \\live.sysinternals.com\tools\whois.exe "
        copy_command = f"{rr} {folder}"
        msg = f"downloading dependencies: {copy_command}"
        log.debug(msg)

        subprocess.call(  # `subprocess` call with `shell=True` identified, security issue
            copy_command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=True,
        )

    def _onWindowsFindWhoisCliAndInstallIfNeeded(self, k: str) -> None:
        paths = os.environ["PATH"].split(";")
        for path in paths:
            wpath = str(pathlib.Path(path) / k)
            if pathlib.Path(wpath).exists():
                self.pc.cmd = wpath  # note we update cmd if we find one
                return

        if self.pc.tryInstallMissingWhoisOnWindows:
            self._tryInstallMissingWhoisOnWindows()

    def _makeWhoisCommandToRunWindows(
        self,
        whoisCommandList: list[str],
    ) -> list[str]:
        if self.pc.cmd == "whois":  # the default string
            k: str = "whois.exe"
            if pathlib.Path(k).exists():
                self.pc.cmd = str(pathlib.Path(k))
            else:
                self._onWindowsFindWhoisCliAndInstallIfNeeded(k)

        whoisCommandList = [self.pc.cmd]

        if self.pc.server:
            return [*whoisCommandList, "-v", "-nobanner", self.domain, self.pc.server]
        return [*whoisCommandList, "-v", "-nobanner", self.domain]

    def _makeWhoisCommandToRun(self) -> list[str]:
        whoisCommandList: list[str] = [self.pc.cmd]
        whoisCommandList = shlex.split(self.pc.cmd) if " " in self.pc.cmd else [self.pc.cmd]

        if self.IS_WINDOWS:
            return self._makeWhoisCommandToRunWindows(
                whoisCommandList=whoisCommandList,
            )

        if self.pc.extractServers:
            whoisCommandList += ["--verbose"]

        if self.pc.server:
            whoisCommandList += ["-h", self.pc.server]

        return [*whoisCommandList, self.domain]

    def _postProcessingResult(self) -> str:
        msg = f"{self.rawWhoisResultString}"
        log.debug(msg)

        # a child killed after a timeout (parse_partial_response) has returncode -9: not a failure of whois
        if not self.pc.ignore_returncode and not self.partialAfterTimeout and self.processHandle.returncode not in {0, 1}:
            # refused / reset: an answer received before the reset is still parsed;
            #   without one (only the cli's own header) it is a failed command, not a parse error (S32)
            for err in self.CONNECTION_ERRORS:
                if err in self.rawWhoisResultString:
                    answer = self.rawWhoisResultString.replace(err, "")
                    if self._hasAnswer(answer):
                        return answer
                    msg = f"whois server did not answer ({err.split(': ', 1)[1]}): {self.rawWhoisResultString.strip()}"
                    raise WhoisCommandFailedError(msg)

            if self.pc.simplistic:
                return self.rawWhoisResultString

            raise WhoisCommandFailedError(self.rawWhoisResultString)

        return str(self.rawWhoisResultString)

    @staticmethod
    def _whoisNotFound(cmd: str) -> WhoisCommandFailedError:
        msg = (
            f"whois command not found: {cmd!r}; install the whois cli "
            "(e.g. apt install whois, dnf install whois, brew install whois) or use rdap only (rdapOnly=True)"
        )
        return WhoisCommandFailedError(msg)

    def _runWhoisCliOnThisOs(self) -> str:
        # LANG=en is added to make the ".jp" output consisent across all environments
        # STDBUF_OFF_CMD needed to not lose data on kill

        env = None
        if self.domain.endswith(".jp"):
            env = {**os.environ, "LANG": "en"}

        whoisCommand = self._makeWhoisCommandToRun()
        # check before running: through stdbuf a missing whois is only "stdbuf: failed to ..." and exit 127
        if not self.IS_WINDOWS and shutil.which(whoisCommand[0]) is None:
            raise self._whoisNotFound(whoisCommand[0])

        try:
            proc = subprocess.Popen(  # ruff: ignore[subprocess-without-shell-equals-true]
                self.STDBUF_OFF_CMD + whoisCommand,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
            )
        except FileNotFoundError as e:
            raise self._whoisNotFound(whoisCommand[0]) from e

        with proc as self.processHandle:
            msg = f"timout: {self.pc.timeout}"
            log.debug(msg)
            self.partialAfterTimeout = False

            try:
                self.rawWhoisResultString = self.processHandle.communicate(
                    timeout=self.pc.timeout,
                )[0].decode(errors="ignore")
            except subprocess.TimeoutExpired as ex:
                # Kill the child process & flush any output buffers
                self.processHandle.kill()
                self.rawWhoisResultString = self.processHandle.communicate()[0].decode(errors="ignore")
                # In most cases whois servers returns partial domain data really fast
                # after that delay occurs (probably intentional) before returning contact data.
                # Add this option to cover those cases
                if not self.pc.parse_partial_response or not self.rawWhoisResultString:
                    msg = f"timeout: query took more then {self.pc.timeout} seconds"
                    raise WhoisCommandTimeoutError(msg) from ex
                self.partialAfterTimeout = True

            return self._postProcessingResult()

    def _returnWhoisPythonFromStaticTestData(self) -> str:
        testDir = os.getenv("TEST_WHOIS_PYTHON")

        pathToTestFile = f"{testDir}/{self.domain}/input"
        if pathlib.Path(pathToTestFile).exists():
            # switch to binary mode as that is what Popen uses; make sure the data is treated exactly the same
            return pathlib.Path(pathToTestFile).read_bytes().decode(errors="ignore")

        msg = f"no test data found for: {pathToTestFile}"
        raise WhoisCommandFailedError(msg)

    # public

    def init(self) -> None:
        self.domain: str = ".".join(self.dc.dList)
        self._specificOnNonWindowsPlatforms()

    def executeWhoisQueryOrReturnFileData(self) -> str:
        # if getenv[TEST_WHOIS_PYTON] then
        #   fake whois by reading static data from a file
        #     this way we can actually implemnt a test run
        #       with known data in and expected data out
        if os.getenv("TEST_WHOIS_PYTHON"):
            return self._returnWhoisPythonFromStaticTestData()

        # slow down before so we can force individual domains at a slower tempo
        if self.pc.slow_down:
            time.sleep(self.pc.slow_down)

        return self._runWhoisCliOnThisOs()
