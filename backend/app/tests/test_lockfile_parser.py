"""
app/tests/test_lockfile_parser.py

Tests for the npm package-lock parser:
- v1 nested dependencies tree
- v2 / v3 flat packages map
- Scoped packages (@babel/core)
- Malformed JSON
- Empty lockfile
- Oversized lockfile
- Unsupported lockfileVersion
"""

import json
import pytest
from app.services.parser.lockfile_parser import (
    parse_package_lock_json,
    LockfileParseError,
    UnsupportedLockfileError,
)


class TestLockfileParser:
    def test_parse_valid_v1_lockfile(self):
        """Should parse npm v1 nested dependencies tree."""
        content = {
            "name": "payment-api",
            "version": "1.0.0",
            "lockfileVersion": 1,
            "dependencies": {
                "internal-router": {
                    "version": "1.4.0",
                    "resolved": "https://registry.npmjs.org/internal-router/-/internal-router-1.4.0.tgz",
                    "dependencies": {
                        "lodash": {
                            "version": "4.17.15",
                            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz",
                        }
                    },
                }
            },
        }

        result = parse_package_lock_json(json.dumps(content))
        assert result.root_name == "payment-api"
        assert result.lockfile_version == 1
        assert len(result.packages) == 2

        pkg_names = {p.name: p.version for p in result.packages}
        assert pkg_names["internal-router"] == "1.4.0"
        assert pkg_names["lodash"] == "4.17.15"

        # Check edges
        edge_pairs = [(e.parent_name, e.child_name) for e in result.edges]
        assert ("payment-api", "internal-router") in edge_pairs
        assert ("internal-router", "lodash") in edge_pairs

    def test_parse_valid_v2_v3_lockfile(self):
        """Should parse npm v2/v3 packages map."""
        content = {
            "name": "payment-api",
            "version": "1.0.0",
            "lockfileVersion": 2,
            "packages": {
                "": {
                    "name": "payment-api",
                    "version": "1.0.0",
                    "dependencies": {
                        "internal-router": "^1.4.0"
                    }
                },
                "node_modules/internal-router": {
                    "version": "1.4.0",
                    "resolved": "https://registry.npmjs.org/internal-router/-/internal-router-1.4.0.tgz",
                    "dependencies": {
                        "lodash": "^4.17.15"
                    }
                },
                "node_modules/lodash": {
                    "version": "4.17.15",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
                }
            }
        }

        result = parse_package_lock_json(json.dumps(content))
        assert result.root_name == "payment-api"
        assert result.lockfile_version == 2
        assert len(result.packages) == 2

        pkg_names = {p.name: p.version for p in result.packages}
        assert pkg_names["internal-router"] == "1.4.0"
        assert pkg_names["lodash"] == "4.17.15"

        edge_pairs = [(e.parent_name, e.child_name) for e in result.edges]
        assert ("payment-api", "internal-router") in edge_pairs
        assert ("internal-router", "lodash") in edge_pairs

    def test_parse_scoped_packages(self):
        """Should correctly detect scopes like @babel."""
        content = {
            "name": "scoped-test",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"@babel/core": "^7.20.0"}},
                "node_modules/@babel/core": {
                    "version": "7.20.0",
                    "resolved": "https://registry.npmjs.org/@babel/core/-/core-7.20.0.tgz"
                }
            }
        }
        result = parse_package_lock_json(json.dumps(content))
        assert len(result.packages) == 1
        pkg = result.packages[0]
        assert pkg.name == "@babel/core"
        assert pkg.scope == "@babel"

    def test_reject_empty_file(self):
        """Empty input should raise LockfileParseError."""
        with pytest.raises(LockfileParseError, match="empty"):
            parse_package_lock_json("")

    def test_reject_malformed_json(self):
        """Malformed JSON string should raise LockfileParseError."""
        with pytest.raises(LockfileParseError, match="Malformed JSON"):
            parse_package_lock_json("{not valid json")

    def test_reject_non_dict_json(self):
        """Array JSON should raise LockfileParseError."""
        with pytest.raises(LockfileParseError, match="JSON object"):
            parse_package_lock_json("[1, 2, 3]")

    def test_reject_unsupported_lockfile_version(self):
        """Unsupported version should raise UnsupportedLockfileError."""
        content = {"name": "test", "lockfileVersion": 99}
        with pytest.raises(UnsupportedLockfileError, match="Unsupported lockfileVersion"):
            parse_package_lock_json(json.dumps(content))

    def test_reject_oversized_file(self):
        """Files exceeding max size limit should be rejected."""
        oversized = b" " * 1024
        with pytest.raises(LockfileParseError, match="exceeds maximum allowed limit"):
            parse_package_lock_json(oversized, max_size_bytes=512)

    def test_empty_dependencies(self):
        """Lockfile with 0 dependencies should parse cleanly."""
        content = {"name": "empty-project", "lockfileVersion": 2, "packages": {"": {}}}
        result = parse_package_lock_json(json.dumps(content))
        assert len(result.packages) == 0
        assert len(result.edges) == 0
