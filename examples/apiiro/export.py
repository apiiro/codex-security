"""Export one repository's Apiiro risks of one category to a local JSON file of pages."""

import argparse
import http.client
import json
import os
from pathlib import Path
from urllib.parse import urlencode, urlsplit

ENDPOINTS = {
    "sast": "/rest-api/v2/risks/sast",
    "oss": "/rest-api/v2/risks/oss",
    "secrets": "/rest-api/v3/risks/secrets",
}
# The risk endpoints return at most 1,000 risks per page.
PAGE_SIZE = 1000


def apiiro_request(base_url, token):
    origin = urlsplit(base_url)
    if origin.scheme != "https" or not origin.hostname or origin.path.strip("/"):
        raise ValueError("The Apiiro base URL must be an HTTPS origin such as https://HOST")
    # http.client includes malformed header values in its exception messages.
    if not token.isascii() or not token.isprintable():
        raise ValueError("The Apiiro API token must be a printable ASCII header value")

    def request(path):
        # A fixed-origin HTTPSConnection does not follow redirects or forward the token.
        connection = http.client.HTTPSConnection(origin.hostname, origin.port, timeout=60)
        try:
            connection.request("GET", path, headers={"Authorization": f"Bearer {token}"})
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError(f"Apiiro returned HTTP {response.status} for GET {path}")
            return response.read()
        finally:
            connection.close()

    return request


def export(category, repository_id, output, request):
    if output.exists():
        raise FileExistsError(f"Export file already exists: {output}")
    pages = []
    token = None
    while True:
        query = {"filters[RepositoryID]": repository_id, "pageSize": PAGE_SIZE}
        if token:
            query["next"] = token
        page = json.loads(request(f"{ENDPOINTS[category]}?{urlencode(query)}"))
        if not isinstance(page, dict) or not isinstance(page.get("items"), list):
            raise ValueError("Apiiro did not return a page of risks")
        pages.append(page)
        token = page.get("next")
        if not token:
            break
    payload = (json.dumps(pages, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    # The export holds security findings: create it readable by its owner only.
    with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(payload)
    return sum(len(page["items"]) for page in pages), len(pages)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--category", required=True, choices=sorted(ENDPOINTS))
    parser.add_argument(
        "--repository-id",
        required=True,
        help="Repository key returned by the Apiiro List repositories API",
    )
    parser.add_argument("--output", required=True, type=Path, help="New local export JSON file")
    parser.add_argument(
        "--base-url",
        default=os.environ.get("APIIRO_BASE_URL"),
        help="HTTPS origin of your Apiiro environment (default: APIIRO_BASE_URL)",
    )
    args = parser.parse_args()
    try:
        token = os.environ.get("APIIRO_API_TOKEN")
        if not args.base_url or not token:
            raise ValueError("Set APIIRO_BASE_URL (or --base-url) and APIIRO_API_TOKEN")
        risks, pages = export(
            args.category, args.repository_id, args.output, apiiro_request(args.base_url, token)
        )
    except (ValueError, OSError, http.client.HTTPException) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(f"Wrote {risks} risk(s) in {pages} page(s) to {args.output}.")


if __name__ == "__main__":
    main()
