"""Bounded, read-only file tools strictly scoped to user-configured allowedDirs."""
from __future__ import annotations

import codecs
from contextlib import contextmanager
import errno
import fnmatch
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import unicodedata

from .config import MCPConfig
from .redact import redact_text


MAX_FILE_BYTES = 1 << 20
MAX_READ_CHARS = 24000
MAX_SCAN_FILES = 20000
MAX_SCAN_ENTRIES = 200000
MAX_SCAN_BYTES = 256 << 20
MAX_SCAN_SECONDS = 10.0
MAX_SCAN_DEPTH = 64
MAX_RESULTS = 100
MAX_DIR_ENTRIES = 200

# macOS maps top-level /tmp -> /private/tmp and /var -> /private/var via system symlinks.
MACOS_SYSTEM_ROOT_SYMLINKS = frozenset((Path("/tmp"), Path("/var"))) if sys.platform == "darwin" else frozenset()

SKIP_DIRS = frozenset((
    "node_modules", "__pycache__", "venv", ".venv", "site-packages",
    "dist", "build", "target", "Pods", "DerivedData",
))

SECRET_NAMES = (
    "*.pem", "*.key", "*.p12", "*.pfx", "*.p8", "*.p7b", "*.p7c", "*.jks",
    "*.keystore", "*.keychain*", "*.kdbx", "*.kdb", "*.ovpn", "*.mobileprovision",
    "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*", "credentials*", "credential*",
    "secrets*", "secret.*", "*token*", "*password*", "*passwd*", "*api_key*",
    "*apikey*", "auth.json", "authinfo*", "netrc*", "kubeconfig*", "service-account*",
    "service_account*", "oauth*", "login-data*", "cookies*", "wallet.dat",
)

# Hidden names permanently refused at any depth, even if listed in allowHiddenPaths.
HARD_BLOCKED_HIDDEN = frozenset((
    ".env", ".git", ".ssh", ".gnupg", ".aws", ".kube", ".docker",
    ".zshenv", ".zshrc", ".zprofile", ".bash_history", ".zsh_history",
    ".netrc", ".npmrc", ".pypirc",
))

# Common non-sensitive project config hidden directories/files allowed inside allowedDirs.
SAFE_HIDDEN_DIRS = frozenset((".github", ".vscode", ".editorconfig.d"))
SAFE_HIDDEN_FILES = (
    ".gitignore", ".gitattributes", ".editorconfig", ".prettierrc*", ".eslintrc*",
    ".stylelintrc*", ".dockerignore", ".python-version", ".nvmrc",
)

SAFE_HIDDEN_FILE_RE = re.compile("|".join(fnmatch.translate(p) for p in SAFE_HIDDEN_FILES))
SECRET_NAME_RE = re.compile("|".join(fnmatch.translate(p) for p in SECRET_NAMES))

MEDIA_SUFFIXES = frozenset((
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".avif", ".ico", ".pdf",
    ".mp4", ".mov", ".mkv", ".avi", ".mp3", ".wav", ".m4a", ".flac", ".aiff",
    ".zip", ".gz", ".tar", ".7z", ".dmg", ".exe", ".dylib", ".so", ".sqlite",
    ".db", ".woff", ".woff2", ".ttf", ".otf", ".docx", ".xlsx", ".pptx",
))


class FileAccessError(ValueError):
    """Raised when a file operation is denied, invalid, or exceeds safety bounds."""

    def __init__(self, message: str, bytes_read: int = 0):
        super().__init__(message)
        self.bytes_read = bytes_read


def parse_positive_int(args: dict, key: str, default: int, maximum: int) -> int:
    value = args.get(key, default)
    if type(value) is not int or not 1 <= value <= maximum:
        raise FileAccessError(f"{key} must be an integer between 1 and {maximum}")
    return value


def parse_text_arg(args: dict, key: str, default: str | None = None) -> str:
    value = args.get(key, default)
    if not isinstance(value, str) or not value.strip() or len(value) > 4096 or any(ord(c) < 32 for c in value):
        raise FileAccessError(f"{key} must be a non-empty string without control characters")
    return value.strip()


class FileTools:
    """Read-only directory listing, file reading, and content search within allowedDirs."""

    def __init__(self, cfg: MCPConfig, *, home: Path | None = None):
        self.cfg = cfg
        self.home = (home or Path.home()).resolve()
        self.allowed_roots: list[Path] = []
        self._allowed_raw_roots: list[Path] = []
        self._excluded_keys: list[str] = []
        self._allow_hidden_keys: list[str] = []
        self._allow_hidden_ancestor_keys: set[str] = set()
        self._listing_failed = False

    def _norm(self, path: Path) -> str:
        return unicodedata.normalize("NFD", str(path)).casefold()

    def expand(self, value: str, *, base: Path | None = None) -> Path:
        if value == "~":
            return self.home
        if value.startswith("~/"):
            return self.home / value[2:]
        path = Path(value)
        if path.is_absolute():
            return path
        anchor = base if base is not None else (self.allowed_roots[0] if self.allowed_roots else self.home)
        return anchor / path

    def _is_excluded(self, path: Path) -> bool:
        normalized = self._norm(path)
        return any(normalized == ex or normalized.startswith(ex + os.sep) for ex in self._excluded_keys)

    def _policy_parts(self, path: Path) -> tuple[str, ...]:
        if path == self.home:
            return ()
        try:
            return path.relative_to(self.home).parts
        except ValueError:
            return path.parts[1:] if path.anchor else path.parts

    def _root_policy_allowed(self, candidate: Path, *, allow_hidden_keys: list[str]) -> bool:
        parts = self._policy_parts(candidate)
        if any(self._part_hard_blocked(p) for p in parts):
            return False
        if not any(p.startswith(".") for p in parts):
            return True
        normalized = self._norm(candidate)
        if allow_hidden_keys and any(
            normalized == k or normalized.startswith(k + os.sep) for k in allow_hidden_keys
        ):
            return True
        return self._hidden_parts_allowed(parts, is_dir=True)

    def _validate_root_no_symlinks(self, raw_abs: Path, entry: str) -> Path | None:
        """Ensure an allowedDirs root neither is nor traverses a symlink (except macOS /tmp, /var aliases)."""
        try:
            lst = os.lstat(raw_abs)
        except FileNotFoundError:
            return None
        except OSError:
            return None
        if stat.S_ISLNK(lst.st_mode):
            raise FileAccessError(f"allowedDirs entry must not be a symlink: {entry}")

        # Walk ancestor components and reject any symlink component.
        if raw_abs == self.home:
            pass
        elif self.home in raw_abs.parents:
            cur = self.home
            for part in raw_abs.relative_to(self.home).parts:
                cur = cur / part
                try:
                    cst = os.lstat(cur)
                except OSError:
                    return None
                if stat.S_ISLNK(cst.st_mode):
                    raise FileAccessError(f"allowedDirs entry must not traverse a symlink: {entry}")
        else:
            cur = Path(raw_abs.anchor)
            for part in raw_abs.parts[1:]:
                cur = cur / part
                if cur in MACOS_SYSTEM_ROOT_SYMLINKS and cur != raw_abs:
                    continue
                try:
                    cst = os.lstat(cur)
                except OSError:
                    return None
                if stat.S_ISLNK(cst.st_mode):
                    raise FileAccessError(f"allowedDirs entry must not traverse a symlink: {entry}")

        try:
            real = raw_abs.resolve(strict=True)
        except (OSError, RuntimeError):
            return None
        if not real.is_dir():
            return None
        return real

    def prepare(self) -> None:
        if not self.cfg.allowed_dirs:
            raise FileAccessError(
                "No allowedDirs configured. Add one or more directories to allowedDirs in config.json."
            )

        excluded: list[str] = []
        for entry in self.cfg.exclude_paths:
            raw = self.expand(entry, base=self.home)
            for candidate in (Path(os.path.abspath(raw)), raw.resolve()):
                k = self._norm(candidate)
                if k not in excluded:
                    excluded.append(k)
        self._excluded_keys = excluded

        candidate_allow_hidden_keys: list[str] = []
        for entry in self.cfg.allow_hidden_paths:
            raw = self.expand(entry, base=self.home)
            if ".." in raw.parts:
                continue
            for candidate in (Path(os.path.abspath(raw)), raw.resolve()):
                k = self._norm(candidate)
                if k not in candidate_allow_hidden_keys:
                    candidate_allow_hidden_keys.append(k)

        resolved_roots: list[Path] = []
        raw_roots: list[Path] = []
        seen_keys: set[str] = set()
        for entry in self.cfg.allowed_dirs:
            raw = self.expand(entry, base=self.home)
            if ".." in raw.parts:
                raise FileAccessError(f"allowedDirs entry must not contain '..': {entry}")
            raw_abs = Path(os.path.abspath(raw))
            if not self._root_policy_allowed(raw_abs, allow_hidden_keys=candidate_allow_hidden_keys):
                raise FileAccessError(f"allowedDirs entry is blocked by sensitive/hidden path policy: {entry}")
            real = self._validate_root_no_symlinks(raw_abs, entry)
            if real is None:
                # Skip missing configured dirs rather than crashing if another dir is valid.
                continue
            if not self._root_policy_allowed(real, allow_hidden_keys=candidate_allow_hidden_keys):
                raise FileAccessError(f"allowedDirs entry is blocked by sensitive/hidden path policy: {entry}")
            if self._is_excluded(raw_abs) or self._is_excluded(real):
                continue
            key = self._norm(real)
            if key not in seen_keys:
                seen_keys.add(key)
                resolved_roots.append(real)
                raw_roots.append(raw_abs)

        if not resolved_roots:
            raise FileAccessError(
                "None of the configured allowedDirs exist or are readable directories."
            )

        self.allowed_roots = resolved_roots
        self._allowed_raw_roots = raw_roots

        self._allow_hidden_keys = []
        self._allow_hidden_ancestor_keys = set()
        for entry in self.cfg.allow_hidden_paths:
            raw = self.expand(entry, base=self.home)
            if ".." in raw.parts:
                continue
            for candidate in (Path(os.path.abspath(raw)), raw.resolve()):
                root = self._matching_root(candidate)
                if root is None:
                    continue
                k = self._norm(candidate)
                if k not in self._allow_hidden_keys:
                    self._allow_hidden_keys.append(k)
                cur = candidate.parent
                while cur != root and root in cur.parents:
                    self._allow_hidden_ancestor_keys.add(self._norm(cur))
                    cur = cur.parent

    def _matching_root(self, path: Path) -> Path | None:
        norm_p = self._norm(path)
        for root in (*self.allowed_roots, *self._allowed_raw_roots):
            norm_r = self._norm(root)
            if norm_p == norm_r or norm_p.startswith(norm_r + os.sep):
                return root
        return None

    def _matching_resolved_root(self, path: Path) -> Path | None:
        norm_p = self._norm(path)
        for root in self.allowed_roots:
            norm_r = self._norm(root)
            if norm_p == norm_r or norm_p.startswith(norm_r + os.sep):
                return root
        return None

    def _part_hard_blocked(self, name: str) -> bool:
        lowered = name.lower()
        if SECRET_NAME_RE.match(lowered):
            return True
        if lowered in HARD_BLOCKED_HIDDEN or lowered.startswith(".env."):
            return True
        return False

    def _is_explicitly_allowed_hidden(self, path: Path) -> bool:
        if not self._allow_hidden_keys:
            return False
        normalized = self._norm(path)
        return any(normalized == root or normalized.startswith(root + os.sep) for root in self._allow_hidden_keys)

    def _is_allowed_hidden_ancestor(self, path: Path) -> bool:
        return bool(self._allow_hidden_ancestor_keys) and self._norm(path) in self._allow_hidden_ancestor_keys

    def _hidden_parts_allowed(self, parts: tuple[str, ...], *, is_dir: bool = False) -> bool:
        for idx, part in enumerate(parts):
            if not part.startswith("."):
                continue
            lowered = part.lower()
            is_last = idx == len(parts) - 1
            if lowered in SAFE_HIDDEN_DIRS:
                continue
            if not is_dir and is_last and SAFE_HIDDEN_FILE_RE.match(lowered):
                continue
            return False
        return True

    def is_allowed(self, path: Path, *, allow_ancestor: bool = False, is_dir: bool = False) -> bool:
        root = self._matching_root(path)
        if root is None:
            return False
        if not self._root_policy_allowed(root, allow_hidden_keys=self._allow_hidden_keys):
            return False
        if self._is_excluded(path):
            return False

        try:
            rel_parts = path.relative_to(root).parts
        except ValueError:
            # Handle NFD/case-insensitive match on macOS APFS/HFS+
            rel_str = str(path)[len(str(root)) :].lstrip(os.sep)
            rel_parts = Path(rel_str).parts if rel_str else ()

        if any(self._part_hard_blocked(p) for p in rel_parts):
            return False
        if not any(p.startswith(".") for p in rel_parts):
            return True
        if self._is_explicitly_allowed_hidden(path):
            return True
        if allow_ancestor and self._is_allowed_hidden_ancestor(path):
            return True
        return self._hidden_parts_allowed(rel_parts, is_dir=is_dir)

    def _check_raw_path_no_symlinks(self, raw_path: Path, display_value: str | Path) -> None:
        """Walk raw_path segment-by-segment before resolve() and reject any symlink component."""
        if not raw_path.is_absolute():
            raw_path = Path(os.path.abspath(raw_path))
        cur = Path(raw_path.anchor or os.sep)
        parts = raw_path.parts[1:] if raw_path.anchor else raw_path.parts
        for part in parts:
            cur = cur / part
            if cur in MACOS_SYSTEM_ROOT_SYMLINKS and cur != raw_path:
                continue
            try:
                cst = os.lstat(cur)
            except OSError:
                raise FileAccessError(
                    f"File or directory does not exist or is inaccessible: {display_value}"
                ) from None
            if stat.S_ISLNK(cst.st_mode):
                raise FileAccessError(f"Symlinks are not permitted: {display_value}")

    def checked(self, value: str | Path, *, allow_ancestor: bool = False, is_dir: bool = False) -> tuple[Path, Path]:
        """Validate path before and after symlink resolution; reject symlinks escaping allowedDirs."""
        raw_path = self.expand(str(value))
        # Reject '..' and disallowed components before normalization.
        if ".." in raw_path.parts or not self.is_allowed(raw_path, allow_ancestor=allow_ancestor, is_dir=is_dir):
            raise FileAccessError(f"Path is outside allowedDirs or blocked by policy: {value}")

        # Walk every component of the original request path before resolve() so intermediate
        # symlinks (even pointing back inside allowedDirs) are caught before resolution hides them.
        self._check_raw_path_no_symlinks(raw_path, value)

        try:
            real = raw_path.resolve(strict=True)
        except (OSError, RuntimeError):
            raise FileAccessError(f"File or directory does not exist or is inaccessible: {value}") from None

        root = self._matching_resolved_root(real)
        if root is None or not self.is_allowed(real, allow_ancestor=allow_ancestor, is_dir=is_dir):
            raise FileAccessError(f"Resolved path is outside allowedDirs or blocked by policy: {value}")

        # Defense-in-depth: ensure no component inside root is a symlink after resolution.
        cur = root
        for part in real.relative_to(root).parts:
            cur = cur / part
            try:
                if os.path.islink(cur):
                    raise FileAccessError(f"Symlinks are not permitted: {value}")
            except OSError:
                raise FileAccessError(f"Path component inaccessible: {value}") from None

        return real, root

    def _open_pinned(self, path: Path, root: Path, *, expect_dir: bool) -> int:
        """Pin every path component from '/' through root to path using O_NOFOLLOW."""
        no_follow = getattr(os, "O_NOFOLLOW", 0)
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | no_follow
        file_flags = os.O_RDONLY | no_follow | os.O_NONBLOCK

        fd = os.open(root.anchor or os.sep, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in root.parts[1:]:
                nxt = os.open(part, dir_flags, dir_fd=fd)
                os.close(fd)
                fd = nxt
            rel_parts = path.relative_to(root).parts
            for idx, part in enumerate(rel_parts):
                is_last = idx == len(rel_parts) - 1
                flags = dir_flags if (expect_dir or not is_last) else file_flags
                nxt = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = nxt
            return fd
        except OSError as exc:
            try:
                os.close(fd)
            except OSError:
                pass
            if exc.errno == errno.ELOOP:
                raise FileAccessError(f"Symlinks are not permitted: {path}") from None
            if exc.errno == errno.ENOTDIR and expect_dir:
                raise FileAccessError("path must be a directory") from None
            raise FileAccessError("File or directory could not be opened (permission denied or changed)") from None

    @contextmanager
    def opened(self, path: Path, root: Path, *, expect_dir: bool = False):
        """Open file or directory descriptor by pinning every component with O_NOFOLLOW."""
        fd = self._open_pinned(path, root, expect_dir=expect_dir)
        try:
            yield fd
        finally:
            os.close(fd)

    def display(self, path: Path) -> str:
        try:
            rel = path.relative_to(self.home)
            return "~" if str(rel) == "." else f"~/{rel}"
        except ValueError:
            return str(path)

    def _read_text_fd(self, fd: int, max_bytes: int = MAX_FILE_BYTES) -> tuple[str, bool, int]:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FileAccessError("Only regular UTF-8 text files can be read")
        raw = bytearray()
        while len(raw) < max_bytes:
            chunk = os.read(fd, min(65536, max_bytes - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        cut = st.st_size > len(raw)
        data = bytes(raw)
        if any(b < 32 and b not in (9, 10, 12, 13) for b in data):
            raise FileAccessError("Binary file content is not readable", len(raw))
        try:
            text = codecs.getincrementaldecoder("utf-8")("strict").decode(data, final=not cut)
        except UnicodeError:
            raise FileAccessError("Non-UTF-8 or binary file content is not readable", len(raw)) from None
        if cut and "\n" in text:
            text = text.rsplit("\n", 1)[0]
        return text, cut, len(raw)

    def read_text(self, path: Path, root: Path, max_bytes: int = MAX_FILE_BYTES) -> tuple[str, bool, int]:
        with self.opened(path, root, expect_dir=False) as fd:
            return self._read_text_fd(fd, max_bytes=max_bytes)

    def run(self, name: str, args: dict) -> tuple[str, str]:
        """Execute list_dir / read_file / search_files. Returns (json_output, resolved_path)."""
        self.prepare()
        default_path = str(self.allowed_roots[0])
        raw_target = parse_text_arg(args, "path", default_path)
        is_dir_tool = name != "read_file"
        path, root = self.checked(raw_target, allow_ancestor=is_dir_tool, is_dir=is_dir_tool)

        try:
            if name == "read_file":
                start = parse_positive_int(args, "start_line", 1, 1_000_000)
                count = parse_positive_int(args, "line_count", 300, 800)
                text, cut, _ = self.read_text(path, root)
                # Redact before slicing lines so multi-line private keys cannot be read mid-block.
                cleaned, _ = redact_text(text)
                lines = cleaned.splitlines()
                selected = "\n".join(lines[start - 1 : start - 1 + count])
                result = {
                    "path": self.display(path),
                    "start_line": start,
                    "text": selected[:MAX_READ_CHARS],
                    "truncated": cut or len(selected) > MAX_READ_CHARS or len(lines) > start - 1 + count,
                }
            elif name == "list_dir":
                with self.opened(path, root, expect_dir=True) as start_fd:
                    result = self._scan(start_fd, path, root, recursive=False)
            elif name == "search_files":
                query = parse_text_arg(args, "query")
                if len(query) > 200:
                    raise FileAccessError("query must be at most 200 characters")
                limit = parse_positive_int(args, "limit", 40, MAX_RESULTS)
                with self.opened(path, root, expect_dir=True) as start_fd:
                    result = self._scan(start_fd, path, root, recursive=True, query=query, limit=limit)
            else:
                raise FileAccessError(f"Unknown file tool: {name}")
            return json.dumps(result, ensure_ascii=False), str(path)
        except OSError:
            raise FileAccessError("File or directory could not be read (permission denied or changed)") from None

    def _scan(
        self,
        start_fd: int,
        start_dir: Path,
        root: Path,
        *,
        recursive: bool,
        query: str = "",
        limit: int = MAX_DIR_ENTRIES,
    ) -> dict:
        started = time.monotonic()
        self._listing_failed = False
        no_follow = getattr(os, "O_NOFOLLOW", 0)
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | no_follow
        file_flags = os.O_RDONLY | no_follow | os.O_NONBLOCK

        try:
            start_stat = os.fstat(start_fd)
        except OSError:
            raise FileAccessError("Directory does not exist or is inaccessible") from None
        if not stat.S_ISDIR(start_stat.st_mode):
            raise FileAccessError("path must be a directory")
        root_dev = start_stat.st_dev

        rows: list[dict] = []
        visited: set[tuple[int, int]] = set()
        entries = 0
        files = 0
        byte_count = 0
        reason = ""
        unreadable = False

        def _walk(dir_fd: int, directory: Path, depth: int) -> None:
            nonlocal entries, files, byte_count, reason, unreadable
            try:
                dir_st = os.fstat(dir_fd)
                if not stat.S_ISDIR(dir_st.st_mode):
                    return
                key = (dir_st.st_dev, dir_st.st_ino)
                if key in visited:
                    return
                visited.add(key)
                scandir_it = os.scandir(dir_fd)
            except OSError:
                unreadable = True
                return

            with scandir_it:
                while True:
                    if reason:
                        return
                    if time.monotonic() - started >= MAX_SCAN_SECONDS:
                        reason = "scan limit or timeout reached"
                        return
                    try:
                        dirent = next(scandir_it)
                    except StopIteration:
                        break
                    except OSError:
                        unreadable = True
                        break

                    if (
                        entries >= MAX_SCAN_ENTRIES
                        or (recursive and files >= MAX_SCAN_FILES)
                        or time.monotonic() - started >= MAX_SCAN_SECONDS
                    ):
                        reason = "scan limit or timeout reached"
                        return
                    entries += 1
                    name = dirent.name
                    if recursive and name in SKIP_DIRS:
                        continue
                    try:
                        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                    except OSError:
                        unreadable = True
                        continue

                    if stat.S_ISLNK(info.st_mode):
                        continue
                    is_dir = stat.S_ISDIR(info.st_mode)
                    is_reg = stat.S_ISREG(info.st_mode)
                    if not is_dir and not is_reg:
                        continue

                    child = directory / name
                    if not self.is_allowed(child, allow_ancestor=is_dir, is_dir=is_dir):
                        continue

                    if is_dir:
                        is_hidden_ancestor_only = not self.is_allowed(child, allow_ancestor=False, is_dir=True)
                        if not recursive:
                            rows.append({"path": self.display(child), "type": "directory"})
                            if len(rows) >= limit:
                                reason = "result limit reached"
                                return
                            continue

                        if info.st_dev != root_dev:
                            continue
                        if depth >= MAX_SCAN_DEPTH:
                            unreadable = True
                            continue
                        try:
                            child_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                        except OSError:
                            unreadable = True
                            continue
                        try:
                            child_st = os.fstat(child_fd)
                            if stat.S_ISDIR(child_st.st_mode) and child_st.st_dev == root_dev:
                                _walk(child_fd, child, depth + 1)
                        except OSError:
                            unreadable = True
                        finally:
                            os.close(child_fd)
                        if is_hidden_ancestor_only:
                            continue
                    else:
                        files += 1
                        if not recursive:
                            rows.append({"path": self.display(child), "type": "file"})
                        else:
                            if info.st_size > MAX_FILE_BYTES or child.suffix.lower() in MEDIA_SUFFIXES:
                                continue
                            if byte_count + info.st_size + 1 > MAX_SCAN_BYTES:
                                reason = "scan byte limit reached"
                                return
                            try:
                                file_fd = os.open(name, file_flags, dir_fd=dir_fd)
                            except OSError:
                                unreadable = True
                                continue
                            try:
                                fst = os.fstat(file_fd)
                                if not stat.S_ISREG(fst.st_mode) or fst.st_size > MAX_FILE_BYTES:
                                    continue
                                source, cut, size = self._read_text_fd(
                                    file_fd, min(MAX_FILE_BYTES, MAX_SCAN_BYTES - byte_count)
                                )
                            except FileAccessError as exc:
                                byte_count += exc.bytes_read
                                if byte_count >= MAX_SCAN_BYTES:
                                    reason = "scan byte limit reached"
                                    return
                                continue
                            except OSError:
                                unreadable = True
                                continue
                            finally:
                                os.close(file_fd)

                            byte_count += size
                            if cut:
                                if byte_count >= MAX_SCAN_BYTES:
                                    reason = "scan byte limit reached"
                                    return
                                continue
                            source, _ = redact_text(source)
                            for line_no, line in enumerate(source.splitlines(), 1):
                                if query.casefold() in line.casefold():
                                    rows.append({"path": self.display(child), "line": line_no, "text": line[:300]})
                                    if len(rows) >= limit:
                                        break

                    if len(rows) >= limit:
                        reason = "result limit reached"
                        return

        _walk(start_fd, start_dir, 0)
        rows.sort(key=lambda r: (r.get("path", ""), r.get("line", 0)))
        reason = reason or ("some entries could not be read" if unreadable or self._listing_failed else "")
        return {
            "path": self.display(start_dir),
            "results": rows,
            "incomplete": bool(reason),
            "message": f"incomplete: {reason}" if reason else "ok",
            "scanned_files": files,
            "scanned_entries": entries,
            "scanned_bytes": byte_count,
        }
