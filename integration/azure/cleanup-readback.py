"""Check an independently retained ARM inventory with a read-only Azure CLI identity."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, ProxyHandler, Request

from arm_identity import ARM, _NoRedirect, uuid_text

ABSENT = {"ResourceNotFound", "ResourceGroupNotFound", "ParentResourceNotFound", "RoleAssignmentDoesNotExist",
          "RoleDefinitionDoesNotExist"}


def validate(item, subscription):
    path, version = item["id"], item["api_version"]
    if (not path.lower().startswith("/subscriptions/" + uuid_text(subscription) + "/")
            or not re.fullmatch(r"/[A-Za-z0-9._()/:-]+", path)
            or any(part in ("", ".", "..") for part in path[1:].split("/"))
            or not re.fullmatch(r"20\d\d-\d\d-\d\d(?:-preview)?", version)):
        raise ValueError("invalid resource in scoped inventory")
    return ARM + path + "?api-version=" + version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    args = parser.parse_args()
    inv = json.loads(args.inventory.read_bytes())
    items = inv["disposable_resources"]
    groups = {path.lower() for path in inv["disposable_group_ids"]}
    paths = {i["id"].lower() for i in items}
    if not groups or not groups <= paths or len(paths) != len(items):
        raise ValueError("expected complete groups and unique enrolled IDs")
    targets = [(i["id"], validate(i, inv["subscription_id"])) for i in items]
    token = json.loads(subprocess.check_output(["az", "account", "get-access-token", "--subscription",
        inv["subscription_id"], "--resource", ARM + "/", "--output", "json"], timeout=30))
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    results = {}
    for resource, url in targets:
        request = Request(url, headers={"Authorization": "Bearer " + token["accessToken"]})
        try:
            with opener.open(request, timeout=20):
                status = "PRESENT"
        except HTTPError as error:
            status = "UNVERIFIED"
            try:
                if error.code == 404 and json.loads(error.read(65536))["error"]["code"] in ABSENT:
                    status = "ABSENT"
            except (ValueError, TypeError, KeyError):
                pass
        except (OSError, URLError):
            status = "UNVERIFIED"
        results[resource] = status
    passed = all(s == "ABSENT" for s in results.values())
    print(json.dumps({"status": "PASS" if passed else "NOT PROVEN",
                      "checked_utc": datetime.now(timezone.utc).isoformat(), "resources": results}, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
