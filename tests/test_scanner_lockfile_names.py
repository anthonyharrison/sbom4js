# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import json
from unittest import mock

from sbom4js.scanner import JavascriptScanner

LOCKFILE = {
    "name": "demo",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {
            "name": "demo",
            "version": "1.0.0",
            "dependencies": {"@actions/core": "^1.10.1", "a": "^1.0.0"},
        },
        "node_modules/@actions/core": {"version": "1.10.1"},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^2.0.0"}},
        "node_modules/a/node_modules/b": {"version": "2.0.0"},
    },
}


def scan(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps(LOCKFILE))
    scanner = JavascriptScanner(False)
    with mock.patch.object(scanner, "package_metadata") as metadata:
        metadata.get_latest_release_time.return_value = None
        metadata.get_checksum.return_value = (None, None)
        metadata.get_originator.return_value = None
        metadata.get_description.return_value = None
        metadata.get_license.return_value = None
        metadata.get_homepage.return_value = None
        metadata.get_downloadlocation.return_value = None
        scanner.set_dependency_file(str(tmp_path))
        scanner.process_dependency()
    return scanner


def test_lockfile_package_paths_use_full_package_name(tmp_path):
    scanner = scan(tmp_path)

    assert list(scanner.get_packages()) == [
        ("demo", "1.0.0"),
        ("@actions/core", "1.10.1"),
        ("a", "1.0.0"),
        ("b", "2.0.0"),
    ]
    purls = [
        package["externalreference"][0][2]
        for package in scanner.get_packages().values()
        if "externalreference" in package
    ]
    assert purls == [
        "pkg:npm/@actions/core@1.10.1",
        "pkg:npm/a@1.0.0",
        "pkg:npm/b@2.0.0",
    ]


def test_nested_lockfile_package_relationships(tmp_path):
    scanner = scan(tmp_path)
    relationships = [
        (r["source"], r["type"], r["target"]) for r in scanner.get_relationships()
    ]

    assert ("demo", "DEPENDS_ON", "@actions/core") in relationships
    assert ("a", "DEPENDS_ON", "b") in relationships
