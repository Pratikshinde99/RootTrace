"""
app/services/parser/lockfile_parser.py

Real npm package-lock.json parser supporting both:
- v1 (recursive `dependencies` tree)
- v2 / v3 (modern flat `packages` structure with node_modules paths)

Security:
- Max file size limits (default 20MB)
- Pure static JSON parsing — NO external process or npm execution
- Safe error handling without leaking internal paths
"""

import json
import re
import tomllib
from typing import Optional, Any
from pydantic import BaseModel, Field

MAX_LOCKFILE_SIZE_BYTES = 20 * 1024 * 1024  # 20 MB limit


class LockfileParseError(Exception):
    """Raised when the uploaded file is invalid JSON or violates structure requirements."""
    pass


class UnsupportedLockfileError(Exception):
    """Raised when the lockfile format/schema version is not supported."""
    pass


class ParsedPackage(BaseModel):
    """Normalized package representation extracted from lockfile."""
    name: str = Field(..., description="Package name (e.g. 'lodash' or '@scoped/pkg')")
    version: str = Field(..., description="Resolved version string (e.g. '4.17.15')")
    ecosystem: str = Field(default="npm", description="Package ecosystem")
    scope: Optional[str] = Field(default=None, description="Scope if package is scoped (e.g. '@babel')")
    resolved_url: Optional[str] = Field(default=None, description="Resolved registry URL if present")
    integrity: Optional[str] = Field(default=None, description="Subresource integrity hash if present")
    is_direct: bool = Field(default=False, description="True if declared as a direct dependency of root")


class ParsedDependencyEdge(BaseModel):
    """Directed dependency relation (parent -> child) in the dependency tree."""
    parent_name: str
    parent_version: Optional[str] = None
    child_name: str
    child_version: Optional[str] = None
    declared_version_spec: Optional[str] = None


class LockfileParseResult(BaseModel):
    """Result of lockfile parsing ready for graph construction."""
    root_name: str = "root"
    lockfile_version: int
    packages: list[ParsedPackage]
    edges: list[ParsedDependencyEdge]
    direct_dependency_names: list[str]


def parse_package_lock_json(content: str | bytes, max_size_bytes: int = MAX_LOCKFILE_SIZE_BYTES) -> LockfileParseResult:
    """
    Parse npm package-lock.json content.

    Supports:
        - lockfileVersion 1 (nested `dependencies` tree)
        - lockfileVersion 2 & 3 (`packages` flat dictionary with `node_modules/...` keys)

    Args:
        content: Raw JSON string or UTF-8 bytes.
        max_size_bytes: Maximum allowed byte length.

    Returns:
        LockfileParseResult containing all discovered packages, dependency edges, and root direct deps.
    """
    if isinstance(content, str):
        content_bytes = content.encode("utf-8")
    else:
        content_bytes = content

    if len(content_bytes) == 0:
        raise LockfileParseError("The provided package-lock.json file is empty.")

    if len(content_bytes) > max_size_bytes:
        raise LockfileParseError(
            f"File size exceeds maximum allowed limit of {max_size_bytes // (1024 * 1024)}MB."
        )

    try:
        data: Any = json.loads(content_bytes.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise LockfileParseError(f"File encoding is not valid UTF-8: {exc}")
    except json.JSONDecodeError as exc:
        raise LockfileParseError(f"Malformed JSON in package-lock.json: {exc.msg} (line {exc.lineno}, col {exc.colno})")

    if not isinstance(data, dict):
        raise LockfileParseError("Root element of package-lock.json must be a JSON object.")

    # Determine lockfileVersion
    lockfile_version = data.get("lockfileVersion", 1)
    if not isinstance(lockfile_version, int) or lockfile_version not in (1, 2, 3):
        raise UnsupportedLockfileError(
            f"Unsupported lockfileVersion: '{lockfile_version}'. RootTrace supports versions 1, 2, and 3."
        )

    root_name = data.get("name") or "root"

    # Identify direct dependency names from root package declaration
    direct_dep_names: set[str] = set()

    # In v2 / v3, root package is data["packages"][""] which represents package.json
    if (
        lockfile_version in (2, 3)
        and isinstance(data.get("packages"), dict)
        and "" in data["packages"]
    ):
        root_pkg = data["packages"][""]
        for dep_key in ("dependencies", "devDependencies"):
            if isinstance(root_pkg.get(dep_key), dict):
                direct_dep_names.update(root_pkg[dep_key].keys())
    else:
        # In v1 (or fallback), check root dependencies/devDependencies
        for dep_key in ("dependencies", "devDependencies"):
            if isinstance(data.get(dep_key), dict):
                direct_dep_names.update(data[dep_key].keys())

    packages_map: dict[str, ParsedPackage] = {}
    edges: list[ParsedDependencyEdge] = []

    if lockfile_version in (2, 3) and "packages" in data and isinstance(data["packages"], dict):
        # Parse using v2/v3 packages map
        _parse_packages_v2_v3(
            packages_dict=data["packages"],
            root_name=root_name,
            direct_dep_names=direct_dep_names,
            packages_map=packages_map,
            edges=edges,
        )
    elif "dependencies" in data and isinstance(data["dependencies"], dict):
        # Parse using v1 dependencies tree (or v2 fallback)
        _parse_dependencies_v1(
            deps_dict=data["dependencies"],
            parent_name=root_name,
            parent_version=None,
            direct_dep_names=direct_dep_names,
            packages_map=packages_map,
            edges=edges,
        )
    else:
        # Empty package-lock or no dependencies declared
        # Still a valid lockfile, but with 0 dependencies
        pass

    return LockfileParseResult(
        root_name=root_name,
        lockfile_version=lockfile_version,
        packages=list(packages_map.values()),
        edges=edges,
        direct_dependency_names=sorted(list(direct_dep_names)),
    )


def _extract_scope(pkg_name: str) -> Optional[str]:
    """Extract scope if package starts with '@', e.g. '@babel/core' -> '@babel'."""
    if pkg_name.startswith("@") and "/" in pkg_name:
        return pkg_name.split("/")[0]
    return None


def _parse_dependencies_v1(
    deps_dict: dict[str, Any],
    parent_name: str,
    parent_version: Optional[str],
    direct_dep_names: set[str],
    packages_map: dict[str, ParsedPackage],
    edges: list[ParsedDependencyEdge],
) -> None:
    """Recursively parse npm v1 nested `dependencies` tree."""
    for pkg_name, pkg_data in deps_dict.items():
        if not isinstance(pkg_data, dict):
            continue

        version = pkg_data.get("version", "").strip()
        if not version:
            continue

        is_direct = (pkg_name in direct_dep_names) or (parent_name == "root")

        # Record edge from parent to this package
        edges.append(
            ParsedDependencyEdge(
                parent_name=parent_name,
                parent_version=parent_version,
                child_name=pkg_name,
                child_version=version,
            )
        )

        # Store package record if not already recorded or if direct
        pkg_key = f"{pkg_name}@{version}"
        if pkg_key not in packages_map or is_direct:
            packages_map[pkg_key] = ParsedPackage(
                name=pkg_name,
                version=version,
                ecosystem="npm",
                scope=_extract_scope(pkg_name),
                resolved_url=pkg_data.get("resolved"),
                integrity=pkg_data.get("integrity"),
                is_direct=is_direct,
            )

        # Recurse into nested dependencies if present
        nested_deps = pkg_data.get("dependencies")
        if isinstance(nested_deps, dict):
            _parse_dependencies_v1(
                deps_dict=nested_deps,
                parent_name=pkg_name,
                parent_version=version,
                direct_dep_names=direct_dep_names,
                packages_map=packages_map,
                edges=edges,
            )


def _parse_packages_v2_v3(
    packages_dict: dict[str, Any],
    root_name: str,
    direct_dep_names: set[str],
    packages_map: dict[str, ParsedPackage],
    edges: list[ParsedDependencyEdge],
) -> None:
    """Parse npm v2 / v3 `packages` structure where paths are keys (e.g. 'node_modules/lodash')."""
    # Mapping from path -> (name, version)
    path_to_pkg: dict[str, tuple[str, str]] = {}

    # First pass: collect all installed packages
    for path_key, pkg_info in packages_dict.items():
        if path_key == "":
            continue  # Root repository manifest

        if not isinstance(pkg_info, dict):
            continue

        # Package name can be inside pkg_info['name'] or deduced from node_modules path
        pkg_name = pkg_info.get("name")
        if not pkg_name:
            if "node_modules/" in path_key:
                pkg_name = path_key.split("node_modules/")[-1]
            else:
                pkg_name = path_key

        version = pkg_info.get("version", "").strip()
        if not version:
            continue

        path_to_pkg[path_key] = (pkg_name, version)
        is_direct = pkg_name in direct_dep_names

        pkg_key = f"{pkg_name}@{version}"
        if pkg_key not in packages_map or is_direct:
            packages_map[pkg_key] = ParsedPackage(
                name=pkg_name,
                version=version,
                ecosystem="npm",
                scope=_extract_scope(pkg_name),
                resolved_url=pkg_info.get("resolved"),
                integrity=pkg_info.get("integrity"),
                is_direct=is_direct,
            )

    # Second pass: wire edges based on root dependencies and subpackage dependencies
    # 1. Edges from Root to direct dependencies
    root_pkg_info = packages_dict.get("", {})
    if isinstance(root_pkg_info, dict):
        for dep_type in ("dependencies", "devDependencies"):
            root_deps = root_pkg_info.get(dep_type, {})
            if isinstance(root_deps, dict):
                for dep_name, version_spec in root_deps.items():
                    # Find resolved version in top-level node_modules/dep_name
                    target_path = f"node_modules/{dep_name}"
                    resolved_version = None
                    if target_path in path_to_pkg:
                        resolved_version = path_to_pkg[target_path][1]
                    else:
                        # Fallback: find any matching package name
                        for _, (p_name, p_ver) in path_to_pkg.items():
                            if p_name == dep_name:
                                resolved_version = p_ver
                                break

                    edges.append(
                        ParsedDependencyEdge(
                            parent_name=root_name,
                            parent_version=None,
                            child_name=dep_name,
                            child_version=resolved_version,
                            declared_version_spec=version_spec,
                        )
                    )

    # 2. Edges from each package to its declared dependencies
    for path_key, pkg_info in packages_dict.items():
        if path_key == "" or not isinstance(pkg_info, dict):
            continue

        if path_key not in path_to_pkg:
            continue

        parent_name, parent_version = path_to_pkg[path_key]
        sub_deps = pkg_info.get("dependencies", {})
        if not isinstance(sub_deps, dict):
            continue

        for child_name, version_spec in sub_deps.items():
            # Look up nested path first: path_key + "/node_modules/" + child_name
            nested_path = f"{path_key}/node_modules/{child_name}"
            top_level_path = f"node_modules/{child_name}"

            child_version = None
            if nested_path in path_to_pkg:
                child_version = path_to_pkg[nested_path][1]
            elif top_level_path in path_to_pkg:
                child_version = path_to_pkg[top_level_path][1]
            else:
                # Fallback to any resolved version of child_name
                for _, (p_name, p_ver) in path_to_pkg.items():
                    if p_name == child_name:
                        child_version = p_ver
                        break

            edges.append(
                ParsedDependencyEdge(
                    parent_name=parent_name,
                    parent_version=parent_version,
                    child_name=child_name,
                    child_version=child_version,
                    declared_version_spec=version_spec,
                )
            )


_REQ_PINNED_RE = re.compile(r"^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)")


def _decode_lockfile_bytes(content: str | bytes, max_size_bytes: int, label: str) -> str:
    content_bytes = content.encode("utf-8") if isinstance(content, str) else content
    if len(content_bytes) == 0:
        raise LockfileParseError(f"The provided {label} file is empty.")
    if len(content_bytes) > max_size_bytes:
        raise LockfileParseError(
            f"File size exceeds maximum allowed limit of {max_size_bytes // (1024 * 1024)}MB."
        )
    try:
        return content_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LockfileParseError(f"File encoding is not valid UTF-8: {exc}")


def parse_requirements_txt(
    content: str | bytes,
    root_name: str = "python-project",
    max_size_bytes: int = MAX_LOCKFILE_SIZE_BYTES,
) -> LockfileParseResult:
    """
    Parse pinned Python dependencies from pip requirements.txt (e.g. `requests==2.28.1`).
    """
    text = _decode_lockfile_bytes(content, max_size_bytes, "requirements.txt")
    packages_map: dict[str, ParsedPackage] = {}
    edges: list[ParsedDependencyEdge] = []
    direct_names: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQ_PINNED_RE.match(line)
        if not match:
            continue
        pkg_name = match.group(1).strip().lower()
        version = match.group(2).strip()
        if not pkg_name or not version:
            continue

        key = f"{pkg_name}@{version}"
        if key not in packages_map:
            packages_map[key] = ParsedPackage(
                name=pkg_name,
                version=version,
                ecosystem="PyPI",
                is_direct=True,
            )
            direct_names.append(pkg_name)
            edges.append(
                ParsedDependencyEdge(
                    parent_name=root_name,
                    parent_version=None,
                    child_name=pkg_name,
                    child_version=version,
                    declared_version_spec=f"=={version}",
                )
            )

    if not packages_map:
        raise LockfileParseError(
            "No pinned package versions (e.g. package==1.2.3) found in requirements.txt."
        )

    return LockfileParseResult(
        root_name=root_name,
        lockfile_version=1,
        packages=list(packages_map.values()),
        edges=edges,
        direct_dependency_names=direct_names,
    )


def parse_poetry_lock(
    content: str | bytes,
    root_name: str = "poetry-project",
    max_size_bytes: int = MAX_LOCKFILE_SIZE_BYTES,
) -> LockfileParseResult:
    """
    Parse Python Poetry lockfile (`poetry.lock`) TOML into packages and dependency graph edges.
    """
    text = _decode_lockfile_bytes(content, max_size_bytes, "poetry.lock")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LockfileParseError(f"Malformed TOML in poetry.lock: {exc}")

    raw_packages = data.get("package")
    if not isinstance(raw_packages, list) or len(raw_packages) == 0:
        raise LockfileParseError("poetry.lock contains no [[package]] entries.")

    name_to_version: dict[str, str] = {}
    parsed_entries: list[tuple[str, str, dict[str, Any]]] = []
    incoming_children: set[str] = set()

    for entry in raw_packages:
        if not isinstance(entry, dict):
            continue
        raw_name = str(entry.get("name", "")).strip()
        version = str(entry.get("version", "")).strip()
        if not raw_name or not version:
            continue
        pkg_name = raw_name.lower()
        name_to_version[pkg_name] = version
        deps = entry.get("dependencies")
        dep_dict = deps if isinstance(deps, dict) else {}
        for dep_name in dep_dict:
            dep_norm = str(dep_name).strip().lower()
            if dep_norm and dep_norm != "python":
                incoming_children.add(dep_norm)
        parsed_entries.append((pkg_name, version, dep_dict))

    if not parsed_entries:
        raise LockfileParseError("No valid packages found in poetry.lock.")

    direct_names = [
        pkg_name for pkg_name, _, _ in parsed_entries if pkg_name not in incoming_children
    ]
    if not direct_names:
        direct_names = [pkg_name for pkg_name, _, _ in parsed_entries]
    direct_set = set(direct_names)

    packages_map: dict[str, ParsedPackage] = {}
    edges: list[ParsedDependencyEdge] = []

    for pkg_name, version, dep_dict in parsed_entries:
        key = f"{pkg_name}@{version}"
        if key not in packages_map:
            packages_map[key] = ParsedPackage(
                name=pkg_name,
                version=version,
                ecosystem="PyPI",
                is_direct=pkg_name in direct_set,
            )

        if pkg_name in direct_set:
            edges.append(
                ParsedDependencyEdge(
                    parent_name=root_name,
                    parent_version=None,
                    child_name=pkg_name,
                    child_version=version,
                    declared_version_spec=version,
                )
            )

        for dep_raw, dep_spec in dep_dict.items():
            child_name = str(dep_raw).strip().lower()
            if not child_name or child_name == "python" or child_name not in name_to_version:
                continue
            spec_str = dep_spec.get("version") if isinstance(dep_spec, dict) else str(dep_spec)
            edges.append(
                ParsedDependencyEdge(
                    parent_name=pkg_name,
                    parent_version=version,
                    child_name=child_name,
                    child_version=name_to_version[child_name],
                    declared_version_spec=str(spec_str) if spec_str else None,
                )
            )

    return LockfileParseResult(
        root_name=root_name,
        lockfile_version=1,
        packages=list(packages_map.values()),
        edges=edges,
        direct_dependency_names=direct_names,
    )


def parse_dependency_file(
    content: str | bytes,
    filename: Optional[str] = None,
    max_size_bytes: int = MAX_LOCKFILE_SIZE_BYTES,
) -> LockfileParseResult:
    """
    Auto-dispatch parser supporting npm package-lock.json, Python poetry.lock, and requirements.txt.
    """
    lower_name = (filename or "").strip().lower()
    if lower_name.endswith(".json"):
        return parse_package_lock_json(content, max_size_bytes=max_size_bytes)
    if lower_name.endswith("poetry.lock") or lower_name.endswith(".lock"):
        return parse_poetry_lock(content, max_size_bytes=max_size_bytes)
    if lower_name.endswith(".txt"):
        return parse_requirements_txt(content, max_size_bytes=max_size_bytes)

    text = _decode_lockfile_bytes(content, max_size_bytes, "dependency lockfile").lstrip()
    if text.startswith("{"):
        return parse_package_lock_json(content, max_size_bytes=max_size_bytes)
    if "[[package]]" in text:
        return parse_poetry_lock(content, max_size_bytes=max_size_bytes)
    if _REQ_PINNED_RE.search(text):
        return parse_requirements_txt(content, max_size_bytes=max_size_bytes)

    return parse_package_lock_json(content, max_size_bytes=max_size_bytes)
