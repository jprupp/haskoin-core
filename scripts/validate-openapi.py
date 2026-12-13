#!/usr/bin/env python3
"""Validate an OpenAPI 3.1 file, JSON or YAML, against the official schemas.

    scripts/validate-openapi.py FILE

The schemas are those that the OpenAPI Initiative publishes for 3.1, kept in
test/data: oas-3.1-schema.json for the structure of the file, and
oas-3.1-schema-base.json, oas-3.1-dialect-base.json and
oas-3.1-meta-base.json, its base schema, dialect and vocabulary, which also
check every schema in the file as JSON Schema 2020-12. Needs the Python
package jsonschema (4.18 or later), and PyYAML for a YAML file. Exits with 0
if the file is valid, 1 with the problems if not.
"""

import json
import pathlib
import sys

import jsonschema
import referencing
import referencing.jsonschema


def load(path):
    text = pathlib.Path(path).read_text(encoding="utf-8")
    if path.endswith((".yaml", ".yml")):
        import yaml

        return yaml.safe_load(text)
    return json.loads(text)


def main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    data = pathlib.Path(__file__).resolve().parent.parent / "test" / "data"
    schemas = [json.loads((data / name).read_text()) for name in
               ("oas-3.1-schema-base.json", "oas-3.1-schema.json",
                "oas-3.1-dialect-base.json", "oas-3.1-meta-base.json")]
    registry = referencing.Registry().with_resources(
        (s["$id"], referencing.jsonschema.DRAFT202012.create_resource(s)) for s in schemas)
    document = load(sys.argv[1])
    validator = jsonschema.Draft202012Validator(schemas[0], registry=registry)
    problems = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    for problem in problems:
        where = "/".join(str(p) for p in problem.absolute_path)
        print(f"{where}: {problem.message}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
