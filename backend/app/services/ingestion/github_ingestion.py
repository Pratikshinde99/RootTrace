"""
app/services/ingestion/github_ingestion.py

Secure ingestion service for public GitHub repositories.
Enforces strict security controls:
- Allowed scheme: HTTPS only
- Allowed host: github.com (exact match, no subdomains, no embedded credentials)
- Zero shell commands, zero subprocess execution, zero package script execution
- Strict allowlisted hosts for outbound requests
- Download-size limits, archive-entry limits, decompression limits, and timeouts
- Path traversal prevention for archive entries
- In-memory lockfile extraction without writing arbitrary files to disk
"""

import io
import re
import tarfile
from urllib.parse import urlparse
from typing import Optional, Tuple
import httpx

from app.services.parser.lockfile_parser import MAX_LOCKFILE_SIZE_BYTES
from app.utils.logger import get_logger

logger = get_logger(__name__)

# Security & resource bounds
MAX_ARCHIVE_DOWNLOAD_BYTES = 15 * 1024 * 1024  # 15 MB
MAX_ARCHIVE_ENTRIES = 5000
CONNECT_TIMEOUT_SECONDS = 10.0
READ_TIMEOUT_SECONDS = 15.0

ALLOWED_HOSTS = {"github.com"}
ALLOWED_SERVICE_HOSTS = {
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
}

OWNER_REGEX = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,38})$")
REPO_REGEX = re.compile(r"^[a-zA-Z0-9_.-]{1,100}$")


class GitHubIngestionError(Exception):
    """Base exception for repository ingestion failures."""
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


class InvalidRepositoryURLError(GitHubIngestionError):
    """Raised when repository URL is malformed, uses unsupported schemes or disallowed hosts."""
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=400)


class RepositoryNotFoundError(GitHubIngestionError):
    """Raised when repository is private, does not exist, or is inaccessible."""
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=404)


class GitHubRateLimitError(GitHubIngestionError):
    """Raised when GitHub API or download service rate-limits the request."""
    def __init__(self, message: str = "GitHub API rate limit exceeded. Please try again later.") -> None:
        super().__init__(message, status_code=429)


class LockfileNotFoundError(GitHubIngestionError):
    """Raised when repository exists but lacks a root-level package-lock.json."""
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=404)


class IngestionSecurityError(GitHubIngestionError):
    """Raised on security violation (path traversal, zip bomb, excessive size)."""
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=413)


def parse_and_validate_github_url(raw_url: str) -> Tuple[str, str, Optional[str]]:
    """
    Validate and parse a GitHub repository URL.

    Requirements:
    - Scheme must be strictly https
    - Host must be strictly github.com
    - No userinfo/credentials (user:pass@)
    - Path must match owner/repo (with optional /tree/branch)

    Returns:
        (owner, repo, branch)
    """
    if not raw_url or not isinstance(raw_url, str):
        raise InvalidRepositoryURLError("Repository URL must be a non-empty string.")

    cleaned_url = raw_url.strip()
    try:
        parsed = urlparse(cleaned_url)
    except Exception as exc:
        raise InvalidRepositoryURLError(f"Malformed URL: {exc}")

    # 1. Scheme check
    if parsed.scheme.lower() != "https":
        raise InvalidRepositoryURLError("Only HTTPS repository URLs are supported (got scheme: " + (parsed.scheme or "none") + ").")

    # 2. Host check
    netloc = parsed.netloc.lower()
    if "@" in netloc:
        raise InvalidRepositoryURLError("Embedded credentials in repository URLs are strictly prohibited.")

    if ":" in netloc:
        hostname = netloc.split(":")[0]
    else:
        hostname = netloc

    if hostname not in ALLOWED_HOSTS:
        raise InvalidRepositoryURLError(f"Unsupported host '{hostname}'. Only public repositories on 'github.com' are allowed.")

    # 3. Path parsing
    path = parsed.path.strip("/")
    if not path:
        raise InvalidRepositoryURLError("URL must contain repository owner and name.")

    parts = path.split("/")
    if len(parts) < 2:
        raise InvalidRepositoryURLError("Invalid GitHub repository path. Expected format: https://github.com/{owner}/{repo}")

    owner = parts[0]
    repo = parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]

    if not OWNER_REGEX.match(owner):
        raise InvalidRepositoryURLError(f"Invalid repository owner name '{owner}'.")

    if not REPO_REGEX.match(repo) or repo in (".", ".."):
        raise InvalidRepositoryURLError(f"Invalid repository name '{repo}'.")

    branch: Optional[str] = None
    if len(parts) >= 4 and parts[2] == "tree":
        branch = "/".join(parts[3:])
        # Basic branch name safety: no backticks, no controls
        if any(c in branch for c in ("\x00", "\n", "\r", " ")):
            raise InvalidRepositoryURLError("Invalid branch name in URL.")

    return owner, repo, branch


MAX_REDIRECTS = 5

# Blocked redirect targets (SSRF protection)
_BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.aws.internal",
}


def _is_private_or_loopback(hostname: str) -> bool:
    """Check if a hostname is a loopback or RFC1918 private IP address."""
    import ipaddress
    try:
        addr = ipaddress.ip_address(hostname)
        return addr.is_loopback or addr.is_private or addr.is_reserved or addr.is_link_local
    except ValueError:
        return False


class GitHubIngestionService:
    """Service for securely retrieving root package-lock.json from public GitHub repos."""

    def __init__(self, client: Optional[httpx.Client] = None) -> None:
        self._custom_client = client

    def _get_client(self) -> httpx.Client:
        if self._custom_client:
            return self._custom_client
        return httpx.Client(
            timeout=httpx.Timeout(READ_TIMEOUT_SECONDS, connect=CONNECT_TIMEOUT_SECONDS),
            follow_redirects=False,  # SECURITY: manual redirect handling via _safe_request
            headers={
                "User-Agent": "RootTrace-Scanner/1.0",
                "Accept": "application/vnd.github.v3+json, application/octet-stream",
            },
        )

    def _safe_request(self, client: httpx.Client, method: str, url: str) -> httpx.Response:
        """
        Perform HTTP request with manual redirect following.
        Validates every redirect hop against ALLOWED_SERVICE_HOSTS and blocks
        loopback, private-network, and cloud metadata endpoints.
        """
        for _hop in range(MAX_REDIRECTS + 1):
            resp = client.request(method, url)

            if not resp.is_redirect:
                return resp

            location = resp.headers.get("location")
            if not location:
                return resp

            # Resolve relative redirects against current URL
            next_url = httpx.URL(location)
            if not next_url.host:
                base = httpx.URL(url)
                next_url = base.copy_with(raw_path=next_url.raw_path)

            target_host = str(next_url.host).lower()
            target_scheme = str(next_url.scheme).lower()

            # Block non-HTTPS redirects
            if target_scheme != "https":
                raise IngestionSecurityError(
                    f"Redirect to non-HTTPS target blocked: {target_scheme}://{target_host}"
                )

            # Block disallowed hosts
            if target_host not in ALLOWED_SERVICE_HOSTS:
                raise IngestionSecurityError(
                    f"Redirect to disallowed host blocked: {target_host}"
                )

            # Block loopback / private / metadata IPs
            if target_host in _BLOCKED_HOSTNAMES or _is_private_or_loopback(target_host):
                raise IngestionSecurityError(
                    f"Redirect to private/loopback/metadata target blocked: {target_host}"
                )

            url = str(next_url)

        raise IngestionSecurityError(
            f"Too many redirects (>{MAX_REDIRECTS}) during GitHub ingestion."
        )

    def fetch_package_lock(
        self,
        repository_url: str,
        specified_branch: Optional[str] = None,
    ) -> Tuple[bytes, str, str, str]:
        """
        Securely retrieve the root package-lock.json from a GitHub repository.

        Returns:
            Tuple of (lockfile_bytes, owner, repo, effective_branch)
        """
        owner, repo, url_branch = parse_and_validate_github_url(repository_url)
        branch = specified_branch or url_branch or "main"

        client = self._get_client()
        should_close = self._custom_client is None

        try:
            # Step 1: Attempt direct raw fetch (efficient, avoids downloading full archive)
            raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/package-lock.json"
            logger.info("GitHub Ingestion | Fetching lockfile via raw URL: %s", raw_url)

            try:
                raw_resp = self._safe_request(client, "GET", raw_url)
                if raw_resp.status_code == 200:
                    content = raw_resp.content
                    if len(content) > MAX_LOCKFILE_SIZE_BYTES:
                        raise IngestionSecurityError(
                            f"Lockfile exceeds maximum allowed size ({MAX_LOCKFILE_SIZE_BYTES // (1024 * 1024)}MB)."
                        )
                    if len(content.strip()) == 0:
                        raise LockfileNotFoundError(f"Root package-lock.json in '{owner}/{repo}' is empty.")
                    return content, owner, repo, branch
                elif raw_resp.status_code == 429:
                    raise GitHubRateLimitError()
                elif raw_resp.status_code == 403:
                    if "rate limit" in raw_resp.text.lower():
                        raise GitHubRateLimitError()
            except (GitHubRateLimitError, IngestionSecurityError, LockfileNotFoundError):
                raise
            except Exception as e:
                logger.warning("GitHub Ingestion | Raw fetch error (%s), falling back to archive", e)

            # If branch was 'main' and failed with 404, check 'master' as common alternative default
            if branch == "main" and not specified_branch and not url_branch:
                raw_master_url = f"https://raw.githubusercontent.com/{owner}/{repo}/master/package-lock.json"
                try:
                    master_resp = self._safe_request(client, "GET", raw_master_url)
                    if master_resp.status_code == 200:
                        content = master_resp.content
                        if len(content) > MAX_LOCKFILE_SIZE_BYTES:
                            raise IngestionSecurityError(
                                f"Lockfile exceeds maximum allowed size ({MAX_LOCKFILE_SIZE_BYTES // (1024 * 1024)}MB)."
                            )
                        return content, owner, repo, "master"
                except Exception:
                    pass

            # Step 2: Attempt archive extraction (inspect tarball for root package-lock.json)
            archive_url = f"https://codeload.github.com/{owner}/{repo}/tar.gz/refs/heads/{branch}"
            logger.info("GitHub Ingestion | Fetching archive: %s", archive_url)

            archive_resp = self._safe_request(client, "GET", archive_url)
            if archive_resp.status_code == 404:
                # Try master fallback
                if branch == "main" and not specified_branch and not url_branch:
                    archive_resp = self._safe_request(client, "GET", f"https://codeload.github.com/{owner}/{repo}/tar.gz/refs/heads/master")
                    if archive_resp.status_code == 200:
                        branch = "master"

            if archive_resp.status_code == 404:
                raise RepositoryNotFoundError(
                    f"Repository '{owner}/{repo}' (branch '{branch}') not found or is private."
                )
            if archive_resp.status_code == 429:
                raise GitHubRateLimitError()
            if archive_resp.status_code == 403:
                raise GitHubRateLimitError("GitHub API rate limit or access restriction encountered.")
            if archive_resp.status_code != 200:
                raise GitHubIngestionError(
                    f"Failed to retrieve repository archive from GitHub (HTTP {archive_resp.status_code}).",
                    status_code=archive_resp.status_code,
                )

            archive_bytes = archive_resp.content
            if len(archive_bytes) > MAX_ARCHIVE_DOWNLOAD_BYTES:
                raise IngestionSecurityError(
                    f"Repository archive exceeds maximum download limit ({MAX_ARCHIVE_DOWNLOAD_BYTES // (1024 * 1024)}MB)."
                )

            # Safely inspect tar archive in-memory
            lockfile_content = self._extract_root_lockfile_from_tar(archive_bytes, owner, repo)
            return lockfile_content, owner, repo, branch

        finally:
            if should_close:
                client.close()

    def _extract_root_lockfile_from_tar(self, archive_bytes: bytes, owner: str, repo: str) -> bytes:
        """
        Safely inspect a tar.gz stream in-memory and extract strictly the root-level package-lock.json.
        Enforces entry limits, path traversal defenses, and size limits.
        """
        try:
            fileobj = io.BytesIO(archive_bytes)
            with tarfile.open(fileobj=fileobj, mode="r:gz") as tar:
                entries_count = 0
                lockfile_member = None

                for member in tar:
                    entries_count += 1
                    if entries_count > MAX_ARCHIVE_ENTRIES:
                        raise IngestionSecurityError(
                            f"Archive entry count exceeds safety threshold of {MAX_ARCHIVE_ENTRIES} entries."
                        )

                    # Security checks for archive member
                    name = member.name.replace("\\", "/")
                    if ".." in name or name.startswith("/"):
                        raise IngestionSecurityError(f"Suspicious path traversal entry in archive: {member.name}")
                    if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                        continue  # Skip unsafe entry types

                    # Top-level directory prefix: GitHub archives wrap content in `{repo}-{ref}/`
                    parts = [p for p in name.split("/") if p]
                    if len(parts) == 2 and parts[1] in ("package-lock.json", "poetry.lock", "requirements.txt"):
                        if parts[1] == "package-lock.json":
                            lockfile_member = member
                            break
                        if lockfile_member is None or parts[1] == "poetry.lock":
                            lockfile_member = member

                if not lockfile_member:
                    raise LockfileNotFoundError(
                        f"No root-level package-lock.json, poetry.lock, or requirements.txt found in repository '{owner}/{repo}'."
                    )

                if lockfile_member.size > MAX_LOCKFILE_SIZE_BYTES:
                    raise IngestionSecurityError(
                        f"Extracted package-lock.json size ({lockfile_member.size} bytes) exceeds limit."
                    )

                extracted_f = tar.extractfile(lockfile_member)
                if not extracted_f:
                    raise LockfileNotFoundError("Could not extract package-lock.json from repository archive.")

                content = extracted_f.read()
                if len(content.strip()) == 0:
                    raise LockfileNotFoundError("Extracted root package-lock.json is empty (0 bytes).")

                return content

        except tarfile.TarError as exc:
            raise GitHubIngestionError(f"Malformed or corrupted repository archive: {exc}", status_code=400)
