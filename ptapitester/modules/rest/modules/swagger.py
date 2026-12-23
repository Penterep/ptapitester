"""
OpenAPI definition file parser

This module parses an OpenAPI definitions file

Supported formats: Swagger 2.0, OpenAPI 3.0.x, 3.1.x and 3.2.x (Swagger 1.2 is rejected)

Arguments:
  --swagger-file (-sf)  path to the definition file
  --swagger-url (-su)   URL of the definition
  --url (-u)            optional, URL of the tested API. Overrides the API URL from the definition (Host and path prefix
                        of the sample requests). Without it the URL from the definition is used (Swagger 2.0: host + basePath,
                        OpenAPI 3.x: servers), then the host of --swagger-url, then www.example.com

Contains:
- Swagger class to parse OpenAPI definition files
- run() function as an entry point for running the test
"""
import functools
import os
import urllib.parse

from ptlibs import ptprint
from ptlibs.ptjsonlib import PtJsonLib
from ptlibs.http.http_client import HttpClient
from argparse import Namespace
from requests import Response
from http import HTTPStatus
import yaml
import json
from json import JSONDecodeError
from xml.sax.saxutils import escape as xml_escape

__TESTLABEL__ = "OpenAPI definition file parser"

# Keys of a Path Item that are operations. "query" was added in OpenAPI 3.2.
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace", "query")

TYPE_MAP = {
    "integer": "Integer",
    "number": "Float",
    "string": "String",
    "boolean": "Boolean",
    "array": "Array",
    "object": "Json",
    "file": "File",
}

# Safety limit for expanding nested objects into child nodes
MAX_EXPAND_DEPTH = 10

NAME_TYPE_HINTS = [
    (["captcha"], "Captcha"),
    (["email", "mail", "e-mail"], "Email"),
    (["phone", "mobile", "telefon"], "Phone"),
    (["guid", "uuid"], "Guid"),
    (["csrf", "csrftoken", "csrf-token", "csrf_token"], "CsrfToken"),
    (["sid", "sessionid"], "SessionId"),
    (["id_", "_id", "ID", "Id"], "Id"),
    (["id", "count", "number"], "Integer"),
    (["file", "upload", "attachment", "filename"], "Filename"),
    (["secret", "token", "key", "api"], "Token"),
    (["login", "username"], "Username"),
    (["ipaddress", "ip-address", "ip_address"], "IpAddress"),
    (["password", "pass"], "Password"),
    (["is_", "has_", "bool", "enabled", "checked", "remember"], "Boolean"),
    (["str", "string", "query"], "String"),
    (["hash"], "Hash"),
    (["ticket"], "Token"),
    (["referer", "referrer", "url", "path", "backurl", "returnurl"], "Path"),
]

# `format` of a `type: string` schema -> webInputType
STRING_FORMAT_MAP = {
    "time": "webInputTypeTime",
    "date": "webInputTypeDate",
    "date-time": "webInputTypeDateTime",
    "password": "webInputTypePassword",
    "byte": "webInputTypeCrypted",
    "binary": "webInputTypeFile",  # already detected as a file by _schema_type(), kept here for completeness
    "email": "webInputTypeEmail",
    "phone": "webInputTypePhone",
    "uuid": "webInputTypeGuid",
    "uri": "webInputTypeUrl",
    # "hostname": "webInputType???",  # TODO: the target value for hostname was incomplete in the request
    "ipv4": "webInputTypeIpAddress",
    "ipv6": "webInputTypeIpAddress",
}

# Sample values of string formats, used when generating the sample request
FORMAT_SAMPLES = {
    "time": "12:00:00Z",
    "date": "2024-01-01",
    "date-time": "2024-01-01T12:00:00Z",
    "password": "password",
    "byte": "c3RyaW5n",
    "binary": "string",
    "email": "user@example.com",
    "phone": "+1234567890",
    "uuid": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    "uri": "https://example.com",
    "hostname": "example.com",
    "ipv4": "192.0.2.1",
    "ipv6": "2001:db8::1",
}

DEFAULT_HOST = "www.example.com"
DEFAULT_SCHEME = "https"
MULTIPART_BOUNDARY = "----PtOpenApiBoundary7MA4YWxkTrZu0gW"
CRLF = "\r\n"

MISSING = object()

PLACEHOLDER = "{{*}}"

PLACEHOLDER_TOKEN = "__PT_PLACEHOLDER__"


class _PlaceholderToken(str):
    """PLACEHOLDER_TOKEN that remembers whether it replaced an object/array (a multipart part keeps its JSON Content-Type)"""
    container = False


class Swagger:
    """Class for parsing the OpenAPI definition file"""

    def __init__(self, args: Namespace, ptjsonlib: PtJsonLib, helpers: object, http_client: HttpClient, common_tests: object,
                 endpoints: set[str]) -> None:
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.helpers = helpers
        self.http_client = http_client
        self.common_tests = common_tests
        self.endpoints = endpoints
        self._resolved_refs: set = set()
        self._version: str | None = None
        # OpenAPI 3.1+ allows keywords next to $ref (e.g. description); 2.0 and 3.0 ignore them
        self._ref_siblings: bool = False

        self.helpers.print_header(__TESTLABEL__)


    def _load_yaml_or_json(self, source: str) -> dict:
        """
        This method loads the content of a YAML/JSON OpenAPI definition file

        Parameters
        ----------
        source: str
            URL or path to the OpenAPI definition file

        Returns
        -------
        dict
            Loaded content
        """
        try:
            content = self._read_source(source)
        except Exception as e:
            ptprint(f"Cannot load {source}: {e}", "ERROR", not self.args.json, indent=4)
            return {}

        try:
            return yaml.safe_load(content)
        except yaml.YAMLError:
            try:
                return json.loads(content)
            except JSONDecodeError:
                ptprint(f"'{source}' is not valid YAML or JSON", "ERROR", not self.args.json, indent=4)
                return {}

    def _read_source(self, source: str) -> str:
        """
        This method retrieves the OpenAPI definition file from a URL or reads the file locally.

        Parameters
        ----------
        source : str
            Source of the OpenAPI definition file (URL or path)

        Returns
        -------
        str
            Read content
        """
        if self._is_url(source):
            response: Response = self.http_client.send_request(url=source, method="GET", allow_redirects=self.args.redirects,
                                                              headers=self.args.headers)

            if response.status_code != HTTPStatus.OK:
                ptprint(f"Could not retrieve OpenAPI definition from {source}. Received status code: {response.status_code}", "ERROR",
                        not self.args.json, indent=4)
                ptprint(f"Full response: {response.text}", "ADDITIONS", self.args.verbose, indent=4, colortext=True)

                return ""

            return response.text
        else:
            openapi_path = os.path.abspath(source)

            with open(openapi_path, "r") as file:
                return file.read()

    @staticmethod
    def _is_url(value: str) -> bool:
        """Returns True if the value is an http(s) URL"""
        return value.startswith(("http://", "https://"))

    def _detect_version(self, content: dict) -> str | None:
        """
        Detects the specification version.

        Parameters
        ----------
        content : dict
            The whole document

        Returns
        -------
        str | None
            "2.0", "3.0", "3.1" or "3.2". None if the document is not a supported OpenAPI/Swagger definition.
        """
        if "swaggerVersion" in content:
            ptprint("Swagger 1.2 is not supported", "ERROR", not self.args.json, indent=4)
            return None

        raw = content.get("swagger") or content.get("openapi")
        if raw is None:
            ptprint("The file is not an OpenAPI/Swagger definition (missing 'swagger' or 'openapi' field)", "ERROR",
                    not self.args.json, indent=4)
            return None

        parts = str(raw).split(".")
        major_minor = ".".join(parts[:2])

        if parts[0] == "2":
            return "2.0"
        if major_minor in ("3.0", "3.1", "3.2"):
            return major_minor
        if parts[0] == "3":
            ptprint(f"OpenAPI {raw} is newer than this parser knows, handling it as 3.2", "INFO", not self.args.json, indent=4)
            return "3.2"

        ptprint(f"Unsupported version: {raw}", "ERROR", not self.args.json, indent=4)
        return None


    def resolve_refs(self, data: dict | list, root: dict, source: str) -> dict | list:
        """
        Goes through the OpenAPI definition file recursively and replaces any $ref references with the object that they point to.

        Supports:
          - internal references:  "#/components/parameters/petId" (or "#/definitions/Pet" in Swagger 2.0)
          - external files:    "./common/params.yaml"
          - external + fragment: "./common/params.yaml#/Pet"
          - URL references:      "https://example.com/api.yaml#/Pet"

        Circular references are cut: the second visit of a reference that is still being resolved becomes {}.

        Parameters
        ----------
        data : dict | list
            Current object being resolved.

        root : dict
            The whole document.

        source : str
            Path or URL of the current document.

        Returns
        -------
        dict | list
            Document without references
        """
        if isinstance(data, dict):
            ref = data.get("$ref")
            if isinstance(ref, str):
                resolved = self._resolve_single_ref(ref, root, source)
                siblings = {k: v for k, v in data.items() if k != "$ref"}
                if self._ref_siblings and siblings and isinstance(resolved, dict):
                    resolved = {**resolved, **self.resolve_refs(siblings, root, source)}
                return resolved
            return {k: self.resolve_refs(v, root, source) for k, v in data.items()}
        if isinstance(data, list):
            return [self.resolve_refs(item, root, source) for item in data]
        return data

    def _resolve_single_ref(self, ref: str, root: dict, source: str) -> dict:
        """
        Resolves a single $ref reference.

        Parameters
        ----------
        ref : str
            Current reference

        root : dict
            Whole document

        source : str
            URL or source file
        """
        key = (source, ref)
        if key in self._resolved_refs:
            return {}
        self._resolved_refs.add(key)

        try:
            return self.__resolve_single_ref(ref, root, source)
        except (KeyError, IndexError, ValueError) as e:
            ptprint(f"Cannot resolve reference '{ref}': {e}", "ADDITIONS", self.args.verbose, indent=4, colortext=True)
            return {}
        finally:
            self._resolved_refs.discard(key)

    def __resolve_single_ref(self, ref: str, root: dict, source: str) -> dict:
        if ref.startswith("#"):

            target = self._lookup_json_pointer(root, ref[1:])
            return self.resolve_refs(target, root, source)

        fragment = ""
        if "#" in ref:
            ref, fragment = ref.split("#", 1)

        external_source = self._resolve_external_path(ref, source)
        external_doc = self._load_yaml_or_json(external_source)

        if fragment:
            target = self._lookup_json_pointer(external_doc, fragment)
        else:
            target = external_doc

        return self.resolve_refs(target, external_doc, external_source)

    def _lookup_json_pointer(self, doc: dict, pointer: str) -> dict:
        """
        Goes through the document using JSON Pointers.

        Parameters
        ----------
        doc : dict
            Current document

        pointer : str
            JSON pointer
        """
        parts = [p for p in pointer.split("/") if p]
        node = doc
        for part in parts:
            part = urllib.parse.unquote(part).replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict):
                if part not in node:
                    raise KeyError(f"Key '{part}' not found in document (pointer: {pointer})")
                node = node[part]
            elif isinstance(node, list):
                node = node[int(part)]
            else:
                raise KeyError(f"Cannot explore type {type(node)} (pointer: {pointer})")
        return node


    def _resolve_external_path(self, ref: str, source: str) -> str:
        """
        Builds and absolute path or URL to an external file

        Parameters
        ----------
        ref : str
            Current reference
        source : str
            URL or source file
        """
        if self._is_url(ref):
            return ref
        if self._is_url(source):
            return urllib.parse.urljoin(source, ref)

        base_dir = os.path.dirname(os.path.abspath(source))
        return os.path.normpath(os.path.join(base_dir, ref))


    def _schema_type(self, schema: dict) -> str | None:
        """
        Determines the raw type of a schema, regardless of the specification version.

        Handles:
          - Swagger 2.0 parameters, where `type` sits directly on the parameter (including `type: file`)
          - OpenAPI 3.1 type arrays, e.g. ["string", "null"]
          - file uploads: `format: binary` (3.0) or `contentMediaType` (3.1)
          - schemas without `type` that still have properties / items / allOf / oneOf / anyOf

        Returns
        -------
        str | None
            Lowercase type name or None if the type cannot be determined
        """
        if not isinstance(schema, dict):
            return None

        raw_type = schema.get("type")
        if isinstance(raw_type, list):
            raw_type = next((t for t in raw_type if t != "null"), None)
        if raw_type == "null":
            raw_type = None

        if raw_type == "string":
            media_type = schema.get("contentMediaType")
            is_json_string = isinstance(media_type, str) and "json" in media_type
            if schema.get("format") == "binary" or (media_type and not is_json_string):
                return "file"

        if isinstance(raw_type, str):
            return raw_type.lower()

        # No explicit type, infer it
        if "properties" in schema or "additionalProperties" in schema:
            return "object"
        if "items" in schema or "prefixItems" in schema:
            return "array"
        for keyword in ("allOf", "oneOf", "anyOf"):
            variants = schema.get(keyword)
            if isinstance(variants, list):
                types = {self._schema_type(variant) for variant in variants} - {None}
                if len(types) == 1:
                    return types.pop()
        return None

    @staticmethod
    def _type_from_name(name: str) -> str | None:
        """webInputType string for an input name according to NAME_TYPE_HINTS, None if no keyword is in the name"""
        if not isinstance(name, str):
            return None
        lowered = name.lower()
        for keywords, type_name in NAME_TYPE_HINTS:
            for keyword in keywords:
                if (keyword in name) if keyword != keyword.lower() else (keyword in lowered):
                    return f"webInputType{type_name}"
        return None

    def _type_name(self, schema: dict, name: str | None = None) -> str | None:
        """Converts a schema into a webInputType string, None if the type cannot be determined"""
        raw_type = self._schema_type(schema)
        if raw_type is None:
            return None

        if raw_type == "string":
            string_format = schema.get("format")
            if isinstance(string_format, str) and string_format.lower() in STRING_FORMAT_MAP:
                return STRING_FORMAT_MAP[string_format.lower()]

        # string / integer / number without a `format`: the name of the input can tell more (e.g. user_hash -> Hash)
        if name and raw_type in ("string", "integer", "number") and not schema.get("format"):
            hinted_type = self._type_from_name(name)
            if hinted_type:
                return hinted_type

        mapped = TYPE_MAP.get(raw_type)
        return f"webInputType{mapped}" if mapped else f"webInputType{raw_type.capitalize()}"

    def _own_limitations(self, schema: dict) -> list[str]:
        """Validation conditions written directly on a schema, e.g. ["enum: available, pending, sold", "minimum: 1"]"""
        limits = []

        enum = schema.get("enum")
        if isinstance(enum, list) and enum:
            limits.append("enum: " + ", ".join(self._scalar_str(value) for value in enum))

        for bound, exclusive in (("minimum", "exclusiveMinimum"), ("maximum", "exclusiveMaximum")):
            value, exclusive_value = schema.get(bound), schema.get(exclusive)
            if exclusive_value is True and value is not None:  # Swagger 2.0 / OpenAPI 3.0: boolean flag next to the bound
                limits.append(f"{exclusive}: {value}")
                continue
            if value is not None:
                limits.append(f"{bound}: {value}")
            if isinstance(exclusive_value, (int, float)) and not isinstance(exclusive_value, bool):  # 3.1: the bound itself
                limits.append(f"{exclusive}: {exclusive_value}")

        for key in ("minLength", "maxLength", "pattern", "minItems", "maxItems", "multipleOf"):
            if key in schema:
                limits.append(f"{key}: {self._scalar_str(schema[key])}")
        if schema.get("uniqueItems") is True:
            limits.append("uniqueItems: true")

        return limits

    def _limitations(self, schema: dict) -> str | None:
        """
        Validation conditions of an input as text for the `limitations` key, None if there are none.

        For an array the conditions of its items are included, e.g. `enum: available, pending, sold` for an array of
        enum strings. Several conditions are separated by "; ".
        """
        limits = []
        while isinstance(schema, dict):
            limits += self._own_limitations(schema)
            if self._schema_type(schema) != "array":
                break
            schema = schema.get("items")
        return "; ".join(limits) or None

    def _parameter_schema(self, parameter: dict) -> dict:
        """
        Returns the dict that describes the type of a parameter.

        - Swagger 2.0 body parameter: `schema`
        - Swagger 2.0 other parameters: the parameter itself (`type`, `format`, `items` are directly on it)
        - OpenAPI 3.x: `schema`, or `content.<mediaType>.schema` (used e.g. by `in: querystring`)
        """
        schema = parameter.get("schema")
        if isinstance(schema, dict):
            return schema

        content = parameter.get("content")
        if isinstance(content, dict) and content:
            media_obj = next(iter(content.values()))
            if isinstance(media_obj, dict):
                return media_obj.get("schema", {})

        return parameter

    def _get_parameter_type(self, parameter: dict) -> str | None:
        """
        Retrieves the type of a parameter

        Parameters
        ----------
        parameter : dict
            Parameter

        Returns
        -------
        str | None
            webInputType string or None if type cannot be determined
        """
        return self._type_name(self._parameter_schema(parameter), parameter.get("name"))

    def _collect_properties(self, schema: dict) -> dict:
        """
        Collects the properties of a schema. Properties of allOf / oneOf / anyOf members are merged in
        (the first definition of a name wins).
        """
        if not isinstance(schema, dict):
            return {}

        properties = dict(schema.get("properties") or {})
        for keyword in ("allOf", "oneOf", "anyOf"):
            for member in schema.get(keyword) or []:
                for name, value in self._collect_properties(member).items():
                    properties.setdefault(name, value)
        return properties

    def _collect_required(self, schema: dict) -> set:
        """Names listed in `required` of an object schema, including the ones of its allOf members"""
        if not isinstance(schema, dict):
            return set()

        required = schema.get("required")
        names = {name for name in required if isinstance(name, str)} if isinstance(required, list) else set()
        for member in schema.get("allOf") or []:
            names |= self._collect_required(member)
        return names

    def _child_required(self, schema: dict) -> set:
        """Required property names of the properties expanded below an input (see _child_properties)"""
        raw_type = self._schema_type(schema)
        if raw_type == "object":
            return self._collect_required(schema)
        if raw_type == "array" and isinstance(schema, dict):
            return self._child_required(schema.get("items"))
        return set()

    @staticmethod
    def _is_required(name: str, prop_schema: dict, required_names: set) -> bool:
        """A property is required if the parent schema lists it in `required` (or it carries `required: true` itself)"""
        return name in required_names or (isinstance(prop_schema, dict) and prop_schema.get("required") is True)

    def _child_properties(self, schema: dict) -> dict:
        """
        Returns the properties that should be expanded below an input.

        - object: its properties
        - array: the properties of the objects inside it (arrays of arrays are followed too)
        - anything else: nothing to expand
        """
        raw_type = self._schema_type(schema)
        if raw_type == "object":
            return self._collect_properties(schema)
        if raw_type == "array" and isinstance(schema, dict):
            return self._child_properties(schema.get("items"))
        return {}


    def _add_input_node(self, name: str, description: str, schema: dict, parent_key: str, nodes_list: list,
                        request_for=None, target: dict | None = None, depth: int = 0, required: bool = False) -> dict:
        """
        Creates a webInput node and, if the input is an object (or an array of objects), expands its properties as
        child webInput nodes (parent = this node), recursively.

        $refs are already resolved at this point (see resolve_refs), so the schema contains the whole object
        definition taken from `components/schemas` (`definitions` in Swagger 2.0).

        `request_for(target)` builds the sample request of the operation with this input replaced by {{*}}; the result
        is stored in the `webInputRequest` property. `target` says where the input sits (see _build_request).
        """
        properties = {
            "name": name,
            "description": description,
            "webInputType": self._type_name(schema, name),
        }
        limitations = self._limitations(schema)
        if limitations:
            properties["limitations"] = limitations
        if required:
            properties["isRequired"] = True
        if request_for and target:
            properties["webInputRequest"] = request_for(target)

        node = self.ptjsonlib.create_node_object("webInput", parent=parent_key, properties=properties)
        nodes_list.append(node)

        if depth < MAX_EXPAND_DEPTH:
            child_required = self._child_required(schema)
            for child_name, child_schema in self._child_properties(schema).items():
                child_description = child_schema.get("description", "") if isinstance(child_schema, dict) else ""
                child_target = {**target, "path": target["path"] + (child_name,)} if target else None
                self._add_input_node(child_name, child_description, child_schema, node["key"], nodes_list,
                                     request_for, child_target, depth + 1,
                                     self._is_required(child_name, child_schema, child_required))

        return node

    def _add_property_nodes(self, properties: dict, parent_key: str, nodes_list: list, request_for, kind: str,
                            key: tuple | None, seen: set | None = None, required_names: set | None = None) -> None:
        """
        Adds an input node for every property of a body schema (nested objects are expanded by _add_input_node).
        `kind` and `key` say which part of the request the properties belong to (see _build_request).
        `seen` makes properties that were already added (e.g. from another media type) be skipped.
        `required_names` are the properties that the body schema lists in `required`.
        """
        for prop_name, prop_schema in properties.items():
            if seen is not None:
                if prop_name in seen:
                    continue
                seen.add(prop_name)

            prop_description = prop_schema.get("description", "") if isinstance(prop_schema, dict) else ""
            self._add_input_node(prop_name, prop_description, prop_schema, parent_key, nodes_list,
                                 request_for, {"kind": kind, "key": key, "path": (prop_name,)},
                                 required=self._is_required(prop_name, prop_schema, required_names or set()))

    def _process_request_body(self, request_body: dict, method_node: dict, nodes_list: list, request_for=None) -> None:
        """
        Handles the requestBody OpenAPI type (OpenAPI 3.x only, Swagger 2.0 uses `in: body` / `in: formData` parameters).

        When the same property is described for several media types (e.g. application/json and application/xml),
        it is added only once.
        """
        if not isinstance(request_body, dict):
            return

        description = request_body.get("description", "Request body")
        content = request_body.get("content", {})
        seen_properties: set[str] = set()
        body_added = False

        for media_obj in content.values():
            schema = media_obj.get("schema", {}) if isinstance(media_obj, dict) else {}
            properties = self._child_properties(schema)

            if properties:
                self._add_property_nodes(properties, method_node["key"], nodes_list, request_for,
                                         "requestBody", None, seen_properties, self._child_required(schema))
            elif not body_added:
                body_added = True
                self._add_input_node("body", description, schema, method_node["key"], nodes_list,
                                     request_for, {"kind": "requestBody", "key": None, "path": ()},
                                     required=request_body.get("required") is True)

    def _iter_operations(self, path_item: dict):
        """
        Yields (method, operation) for every operation of a Path Item in document order.

        Only real HTTP methods are taken. A Path Item also holds `summary`, `description`, `servers`, `parameters`,
        `x-*` extensions and so on, none of which is an operation.
        OpenAPI 3.2 custom methods from `additionalOperations` are included.
        """
        for key, details in path_item.items():
            if key in HTTP_METHODS and isinstance(details, dict):
                yield key, details
            elif key == "additionalOperations" and isinstance(details, dict):
                for custom_method, custom_details in details.items():
                    if isinstance(custom_details, dict):
                        yield custom_method.lower(), custom_details


    @staticmethod
    def _scalar_str(value) -> str:
        """Converts a sample value to text for URLs, headers and forms"""
        if isinstance(value, bool):
            return "true" if value else "false"
        if value is None:
            return ""
        if isinstance(value, (dict, list)):
            return json.dumps(value, separators=(",", ":"), ensure_ascii=False)
        return str(value)

    def _join_value(self, value) -> str:
        """Comma separated form of a value, used for path and header parameters"""
        if isinstance(value, list):
            return ",".join(self._scalar_str(item) for item in value)
        if isinstance(value, dict):
            return ",".join(f"{key},{self._scalar_str(item)}" for key, item in value.items())
        return self._scalar_str(value)

    @staticmethod
    def _preferred_media_type(media_types: list) -> str:
        """Picks application/json, then any other JSON type, then the first one"""
        media_types = [str(media_type) for media_type in media_types]
        for media_type in media_types:
            if media_type.split(";")[0].strip().lower() == "application/json":
                return media_type
        for media_type in media_types:
            if "json" in media_type.lower():
                return media_type
        return media_types[0]

    def _mark(self, value, path: tuple):
        """
        Replaces the part of a sample value that `path` points to with the placeholder token.

        `path` is a tuple of property names. Arrays are followed into their elements (the sample has one element,
        but if a spec example has more, they are all covered). An array (or array of objects) that is the target
        itself has every one of its elements replaced; any other target is replaced as a whole value.
        """
        if not path:
            if isinstance(value, list):
                return [PLACEHOLDER_TOKEN for _ in value] or [PLACEHOLDER_TOKEN]
            token = _PlaceholderToken(PLACEHOLDER_TOKEN)
            token.container = isinstance(value, dict)
            return token
        if isinstance(value, list):
            return [self._mark(item, path) for item in value]
        if isinstance(value, dict) and path[0] in value:
            return {**value, path[0]: self._mark(value[path[0]], path[1:])}
        return value

    def _apply_target(self, value, target: dict | None, kind: str, key: tuple | None = None):
        """Marks the targeted part of `value` if `target` is the input identified by (kind, key), otherwise returns it as it is"""
        if target and target["kind"] == kind and target["key"] == key:
            return self._mark(value, target["path"])
        return value

    def _sample_value(self, schema: dict, depth: int = 0):
        """
        Generates a sample value for a schema.

        Order: example > default > const > first enum value > value generated from the type
        (integer/number 0, boolean true, string "string" or a value matching its format, objects and arrays recursively).
        readOnly properties are left out because they must not be sent in a request.
        """
        if not isinstance(schema, dict) or depth > MAX_EXPAND_DEPTH:
            return None

        if "example" in schema:
            return schema["example"]
        if "x-example" in schema:  # Swagger 2.0 non-body parameters
            return schema["x-example"]
        examples = schema.get("examples")
        if isinstance(examples, list) and examples:  # 3.1 / JSON Schema
            return examples[0]
        if "default" in schema:
            return schema["default"]
        if "const" in schema:
            return schema["const"]
        if isinstance(schema.get("enum"), list) and schema["enum"]:
            return schema["enum"][0]

        # oneOf / anyOf: one valid variant is enough
        for keyword in ("oneOf", "anyOf"):
            variants = schema.get(keyword)
            if isinstance(variants, list) and variants and not schema.get("properties"):
                variant = next((v for v in variants if isinstance(v, dict) and v.get("type") != "null"), variants[0])
                return self._sample_value(variant, depth + 1)

        raw_type = self._schema_type(schema)

        if raw_type == "object":
            properties = self._collect_properties(schema)
            if properties:
                return {name: self._sample_value(prop_schema, depth + 1) for name, prop_schema in properties.items()
                        if not (isinstance(prop_schema, dict) and prop_schema.get("readOnly"))}
            additional = schema.get("additionalProperties")
            if isinstance(additional, dict) and additional:
                return {"additionalProp1": self._sample_value(additional, depth + 1)}
            return {}

        if raw_type == "array":
            items = schema.get("items")
            return [self._sample_value(items, depth + 1)] if isinstance(items, dict) else []

        if raw_type in ("integer", "number"):
            minimum = schema.get("minimum")
            return minimum if isinstance(minimum, (int, float)) and not isinstance(minimum, bool) else 0

        if raw_type == "boolean":
            return True

        string_format = schema.get("format")
        if isinstance(string_format, str):
            return FORMAT_SAMPLES.get(string_format.lower(), "string")
        return "string"

    def _parameter_sample(self, parameter: dict):
        """Sample value of a parameter. Example on the parameter wins over the one in its schema."""
        if "example" in parameter:
            return parameter["example"]
        examples = parameter.get("examples")  # 3.x: map of Example Objects
        if isinstance(examples, dict) and examples:
            first = next(iter(examples.values()))
            if isinstance(first, dict) and "value" in first:
                return first["value"]
        return self._sample_value(self._parameter_schema(parameter))

    @staticmethod
    def _media_example(media_obj: dict):
        """Example given on a Media Object (OpenAPI 3.x requestBody), MISSING if there is none"""
        if "example" in media_obj:
            return media_obj["example"]
        examples = media_obj.get("examples")
        if isinstance(examples, dict) and examples:
            first = next(iter(examples.values()))
            if isinstance(first, dict) and "value" in first:
                return first["value"]
        return MISSING

    def _server_parts(self, root: dict, path_item: dict, details: dict, source: str) -> tuple[str, str, str]:
        """
        Returns (scheme, host, base path) of the API.

        - The URL of the tested API (`-u/--url`), if given: its host and path (e.g. https://www.example.com/api/v1)
        - Swagger 2.0: `host` and `basePath`
        - OpenAPI 3.x: the first of `servers` (operation level, then path level, then root), with variables replaced
          by their defaults
        If the definition gives no host (e.g. a relative server URL), the host of the definition's own URL is used,
        otherwise DEFAULT_HOST.

        The scheme is the one of the URL above. If it has none: Swagger 2.0 `schemes` (https preferred), then the
        scheme of the definition's own URL (what the Swagger 2.0 specification says too), then DEFAULT_SCHEME.
        """
        source_scheme = urllib.parse.urlsplit(source).scheme if self._is_url(source) else ""
        spec_scheme = ""
        if self._version == "2.0":
            schemes = [str(scheme).lower() for scheme in root.get("schemes") or []]
            spec_scheme = "https" if "https" in schemes else (schemes[0] if schemes else "")
        default_scheme = spec_scheme or source_scheme or DEFAULT_SCHEME

        api_url = getattr(self.args, "url", None)
        if api_url:
            parts = urllib.parse.urlsplit(api_url if "://" in api_url else "//" + api_url)
            if parts.netloc:
                return parts.scheme or default_scheme, parts.netloc, parts.path.rstrip("/")

        scheme = ""
        if self._version == "2.0":
            host = str(root.get("host") or "")
            base_path = str(root.get("basePath") or "")
        else:
            servers = details.get("servers") or path_item.get("servers") or root.get("servers") or []
            server = servers[0] if servers and isinstance(servers[0], dict) else {}
            url = str(server.get("url", "/"))
            for var_name, var in (server.get("variables") or {}).items():
                url = url.replace("{" + var_name + "}", str(var.get("default", "")) if isinstance(var, dict) else "")
            parts = urllib.parse.urlsplit(url)
            scheme, host, base_path = parts.scheme, parts.netloc, parts.path

        if not host and self._is_url(source):
            host = urllib.parse.urlsplit(source).netloc
        return scheme or default_scheme, host or DEFAULT_HOST, base_path.rstrip("/")

    def _endpoint_url(self, path: str, path_item: dict, root: dict, source: str) -> str:
        """
        Full URL of an endpoint, e.g. https://www.example.com/api/v1/pet/{petId}. Path parameters are left as they are
        in the definition. Servers set on a single operation are not considered, the endpoint is shared by all methods.
        """
        scheme, host, base_path = self._server_parts(root, path_item, {}, source)
        return f"{scheme}://{host}{base_path}{path if path.startswith('/') else '/' + path}"

    def _shallow_lookup(self, root: dict, ref: str) -> dict:
        """Follows an internal $ref without resolving what is inside the target (cheap, used for responses)"""
        if not ref.startswith("#"):
            return {}
        try:
            target = self._lookup_json_pointer(root, ref[1:])
        except (KeyError, IndexError, ValueError):
            return {}
        return target if isinstance(target, dict) else {}

    def _accept_media_type(self, details: dict, root: dict) -> str:
        """Media type for the Accept header: the first one the operation can respond with, */* if unknown"""
        if self._version == "2.0":
            produces = details.get("produces") or root.get("produces") or []
            return self._preferred_media_type(produces) if produces else "*/*"

        responses = details.get("responses")
        if isinstance(responses, dict):
            def rank(code) -> tuple:  # successful responses first, then default, then the rest
                code = str(code)
                return (0 if code.startswith("2") else 1 if code == "default" else 2, code)

            for code in sorted(responses, key=rank):
                response = responses[code]
                if isinstance(response, dict) and isinstance(response.get("$ref"), str):
                    response = self._shallow_lookup(root, response["$ref"])
                response_content = response.get("content") if isinstance(response, dict) else None
                if isinstance(response_content, dict) and response_content:
                    return self._preferred_media_type(list(response_content))
        return "*/*"

    def _query_pairs(self, parameter: dict, value) -> list[str]:
        """Serializes a query parameter (arrays as repeated keys, objects as deepObject or key=value pairs)"""
        quote = lambda text: urllib.parse.quote(self._scalar_str(text), safe="")
        name = parameter["name"]

        if isinstance(value, dict):
            if parameter.get("style") == "deepObject":
                return [f"{quote(name)}[{quote(key)}]={quote(item)}" for key, item in value.items()]
            return [f"{quote(key)}={quote(item)}" for key, item in value.items()]
        if isinstance(value, list):
            return [f"{quote(name)}={quote(item)}" for item in value]
        return [f"{quote(name)}={quote(value)}"]

    def _form_pairs(self, value) -> list[str]:
        """Serializes the properties of an object for application/x-www-form-urlencoded"""
        quote = lambda text: urllib.parse.quote(self._scalar_str(text), safe="")
        pairs = []
        for name, item in (value.items() if isinstance(value, dict) else []):
            for element in (item if isinstance(item, list) else [item]):
                pairs.append(f"{quote(name)}={quote(element)}")
        return pairs

    def _multipart_body(self, value, file_fields: set) -> str:
        """Builds a multipart/form-data body, file fields get a sample file"""
        parts = []
        for name, item in (value.items() if isinstance(value, dict) else []):
            if name in file_fields:
                file_content = PLACEHOLDER_TOKEN if item == PLACEHOLDER_TOKEN else "sample file content"
                parts.append(f'Content-Disposition: form-data; name="{name}"; filename="sample.bin"{CRLF}'
                             f'Content-Type: application/octet-stream{CRLF}{CRLF}{file_content}')
            elif isinstance(item, (dict, list)) or getattr(item, "container", False):
                parts.append(f'Content-Disposition: form-data; name="{name}"{CRLF}Content-Type: application/json{CRLF}{CRLF}'
                             + json.dumps(item, separators=(",", ":"), ensure_ascii=False))
            else:
                parts.append(f'Content-Disposition: form-data; name="{name}"{CRLF}{CRLF}{self._scalar_str(item)}')

        body = "".join(f"--{MULTIPART_BOUNDARY}{CRLF}{part}{CRLF}" for part in parts)
        return body + f"--{MULTIPART_BOUNDARY}--{CRLF}"

    def _to_xml(self, name: str, value) -> str:
        """Minimal XML serialization of a sample value"""
        if isinstance(value, list):
            return "".join(self._to_xml(name, item) for item in value)
        if isinstance(value, dict):
            inner = "".join(self._to_xml(key, item) for key, item in value.items())
        else:
            inner = xml_escape(self._scalar_str(value))
        return f"<{name}>{inner}</{name}>"

    def _encode_body(self, media_type: str, value, file_fields: set) -> tuple[str, str]:
        """Serializes a sample value according to the media type. Returns (Content-Type, body)."""
        base = media_type.split(";")[0].strip().lower()

        if base == "application/x-www-form-urlencoded":
            return media_type, "&".join(self._form_pairs(value))
        if base == "multipart/form-data":
            return f"multipart/form-data; boundary={MULTIPART_BOUNDARY}", self._multipart_body(value, file_fields)
        if base == "*/*" or "json" in base:
            text = json.dumps(value, indent=2, ensure_ascii=False).replace("\n", CRLF)
            return ("application/json" if base == "*/*" else media_type), text
        if "xml" in base:
            return media_type, f'<?xml version="1.0" encoding="UTF-8"?>{CRLF}{self._to_xml("root", value)}'
        return media_type, value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)

    def _build_body(self, details: dict, request_body: dict, params: list, root: dict,
                    target: dict | None = None) -> tuple[str | None, str]:
        """
        Builds the body of the sample request. Returns (Content-Type, body), (None, "") if the operation has no body.

        - Swagger 2.0: `in: body` parameter, or `in: formData` parameters (multipart if there is a file)
        - OpenAPI 3.x: `requestBody`; example of the media type if given, otherwise generated from its schema
        When several media types are available, JSON is preferred.
        """
        file_fields: set = set()

        if self._version == "2.0":
            consumes = details.get("consumes") or root.get("consumes") or []
            body_param = next((p for p in params if p.get("in") == "body"), None)
            form_params = [p for p in params if p.get("in") == "formData"]

            if body_param:
                media_type = self._preferred_media_type(consumes) if consumes else "application/json"
                value = self._sample_value(self._parameter_schema(body_param))
                value = self._apply_target(value, target, "param", (body_param["name"], "body"))
            elif form_params:
                file_fields = {p["name"] for p in form_params if self._schema_type(self._parameter_schema(p)) == "file"}
                form_types = [t for t in consumes if str(t).split(";")[0].strip().lower()
                              in ("multipart/form-data", "application/x-www-form-urlencoded")]
                if file_fields:
                    media_type = "multipart/form-data"
                elif form_types:
                    media_type = str(form_types[0])
                else:
                    media_type = "application/x-www-form-urlencoded"
                value = {p["name"]: self._apply_target(self._parameter_sample(p), target, "param", (p["name"], "formData"))
                         for p in form_params}
            else:
                return None, ""
        else:
            body_content = request_body.get("content") if isinstance(request_body, dict) else None
            if not isinstance(body_content, dict) or not body_content:
                return None, ""

            media_type = self._preferred_media_type(list(body_content))
            media_obj = body_content[media_type] if isinstance(body_content[media_type], dict) else {}
            schema = media_obj.get("schema", {})
            value = self._media_example(media_obj)
            if value is MISSING:
                value = self._sample_value(schema)
            value = self._apply_target(value, target, "requestBody")
            file_fields = {name for name, prop_schema in self._collect_properties(schema).items()
                           if self._schema_type(prop_schema) == "file"}

        return self._encode_body(media_type, value, file_fields)

    def _build_request(self, method: str, path: str, path_item: dict, details: dict, params: list,
                       request_body: dict, root: dict, source: str, target: dict | None = None) -> str:
        """
        Builds a sample HTTP request for an operation, lines delimited by \\r\\n.

        With `target` (the input that a webInput node stands for) the same request is built, but the value of that input
        is replaced by {{*}}. `target` is {"kind": "param" | "requestBody", "key": (name, in) | None, "path": (names...)};
        `path` is empty for the input itself and has the property names for inputs nested in an object.
        Content-Length is left as in the original request.

            POST /api/v1/pet HTTP/1.1
            Host: www.example.com
            Accept: application/json
            Content-Type: application/json
            Content-Length: 232

            {...}
        """
        _, host, base_path = self._server_parts(root, path_item, details, source)

        request_path = path
        query: list[str] = []
        headers: list[str] = []
        cookies: list[str] = []
        for param in params:
            location = param.get("in")
            name = param["name"]
            value = self._apply_target(self._parameter_sample(param), target, "param", (name, location))

            if location == "path":
                request_path = request_path.replace("{" + name + "}", urllib.parse.quote(self._join_value(value), safe=""))
            elif location == "query":
                query.extend(self._query_pairs(param, value))
            elif location == "header":
                # The specification says these three header parameters must be ignored
                if str(name).lower() not in ("accept", "content-type", "authorization"):
                    headers.append(f"{name}: {self._join_value(value)}")
            elif location == "cookie":
                cookies.append(f"{name}={self._join_value(value)}")

        if not request_path.startswith("/"):
            request_path = "/" + request_path
        request_target = f"{base_path}{request_path}" + (f"?{'&'.join(query)}" if query else "")

        content_type, body = self._build_body(details, request_body, params, root, target)
        length_body = self._build_body(details, request_body, params, root)[1] if target else body

        lines = [
            f"{method.upper()} {request_target} HTTP/1.1",
            f"Host: {host}",
            f"Accept: {self._accept_media_type(details, root)}",
            *headers,
        ]
        if cookies:
            lines.append("Cookie: " + "; ".join(cookies))
        if content_type:
            lines.append(f"Content-Type: {content_type}")
        if length_body:
            lines.append(f"Content-Length: {len(length_body.encode('utf-8'))}")
        elif method.lower() in ("post", "put", "patch"):
            lines.append("Content-Length: 0")

        request = CRLF.join(lines) + CRLF + CRLF + body
        # In JSON the whole value is replaced, so the quotes of a string go too ("name": {{*}})
        return request.replace(f'"{PLACEHOLDER_TOKEN}"', PLACEHOLDER).replace(PLACEHOLDER_TOKEN, PLACEHOLDER)

    def convert(self) -> list:
        source = getattr(self.args, "swagger_file", None) or getattr(self.args, "swagger_url", None)
        if not source:
            ptprint("Specify the definition with --swagger-file or --swagger-url", "ERROR", not self.args.json, indent=4)
            return []
        content = self._load_yaml_or_json(source)

        if not isinstance(content, dict) or not content:
            return []

        self._version = self._detect_version(content)
        if self._version is None:
            return []
        self._ref_siblings = self._version in ("3.1", "3.2")

        info = content.get("info", {})
        root: dict = self.ptjsonlib.create_node_object(
            "webApi",
            properties={
                "name": info.get("title"),
                #"webApiType": "webApiTypeRest",
                "description": info.get("description"),
            }
        )
        nodes_list = [root]

        for path, path_item in (content.get("paths") or {}).items():
            if path.startswith("x-") or not isinstance(path_item, dict):
                continue

            if "$ref" in path_item:  # the whole Path Item can be a reference
                path_item = self.resolve_refs(path_item, content, source)
                if not isinstance(path_item, dict):
                    continue

            path_level_params = self.resolve_refs(path_item.get("parameters", []), content, source)

            endpoint_node: dict = self.ptjsonlib.create_node_object(
                "webApiEndpoint",
                parent=root["key"],
                properties={"name": path, "url": self._endpoint_url(path, path_item, content, source)}
            )
            nodes_list.append(endpoint_node)

            for method, details in self._iter_operations(path_item):
                method_node = self.ptjsonlib.create_node_object(
                    "webApiMethod",
                    parent=endpoint_node["key"],
                    properties={
                        "name": method.upper(),
                        "webHttpMethod": f"webHttpMethod{method.capitalize()}",
                        "description": details.get("summary"),
                    }
                )
                nodes_list.append(method_node)

                operation_params = self.resolve_refs(details.get("parameters", []), content, source)
                merged_params: dict[tuple, dict] = {}
                for param in [*path_level_params, *operation_params]:
                    if isinstance(param, dict) and param.get("name"):
                        merged_params[(param["name"], param.get("in"))] = param

                request_body = self.resolve_refs(details.get("requestBody"), content, source)

                request_for = functools.partial(self._build_request, method, path, path_item, details,
                                                list(merged_params.values()), request_body, content, source)
                method_node["properties"]["webInputRequest"] = request_for()

                for parameter in merged_params.values():
                    param_key = (parameter.get("name"), parameter.get("in"))
                    param_schema = self._parameter_schema(parameter)
                    body_properties = self._child_properties(param_schema) if parameter.get("in") == "body" else {}

                    if body_properties:
                        # Swagger 2.0 body: like an OpenAPI 3.x requestBody, its properties are the inputs of the method
                        # (no `body` node; for an array body these are the properties of its items)
                        self._add_property_nodes(body_properties, method_node["key"], nodes_list, request_for,
                                                 "param", param_key, None, self._child_required(param_schema))
                    else:
                        self._add_input_node(parameter.get("name"), parameter.get("description", ""), param_schema,
                                             method_node["key"], nodes_list, request_for,
                                             {"kind": "param", "key": param_key, "path": ()},
                                             required=parameter.get("required") is True)

                if request_body:
                    self._process_request_body(request_body, method_node, nodes_list, request_for)

        return nodes_list

    def run(self) -> None:
        """
        This module parses a OpenAPI definition file from a URL or source file into a format compatible with the Penterep
        JSON format.
        """
        self.ptjsonlib.add_nodes(self.convert())
        ptprint(f"{json.dumps(self.ptjsonlib.json_object, indent=4)}", "TEXT", not self.args.json)


def run(args, ptjsonlib, helpers, http_client, common_tests, endpoints):
    """Entry point for running the OpenAPI definition parser"""
    Swagger(args, ptjsonlib, helpers, http_client, common_tests, endpoints).run()