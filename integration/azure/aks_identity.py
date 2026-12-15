"""Azure access for AKS services with a single configured federated identity."""

import os
import re
import time
from urllib.request import ProxyHandler, build_opener

from arm_identity import ARM, _NoRedirect, uuid_text

TOKEN_PATH = "/var/run/secrets/azure/tokens/azure-identity-token"
STORAGE = "https://storage.azure.com/"
AUTHORITY = "https://login.microsoftonline.com"


class Workload:
    """An exchange error must never select the node identity or an operator account."""

    def __init__(self, config, client_id):
        from azure.identity import WorkloadIdentityCredential

        tenant, client = uuid_text(config["tenant"]), uuid_text(client_id)
        name = config["account"]
        if (
            set(config) != {"tenant", "account", "namespace", "client_id"}
            or client != uuid_text(config["client_id"])
            or not all(re.fullmatch("[a-z][a-z0-9-]{1,61}[a-z0-9]", v) for v in (name, config["namespace"]))
            or os.environ.get("AZURE_CLIENT_ID") != client
            or os.environ.get("AZURE_TENANT_ID") != tenant
            or os.environ.get("AZURE_FEDERATED_TOKEN_FILE") != TOKEN_PATH
            or os.environ.get("AZURE_AUTHORITY_HOST", "").rstrip("/") != AUTHORITY
            or os.environ.get("POD_NAMESPACE") != config["namespace"]
            or os.environ.get("SERVICE_ACCOUNT") != name
            or any(
                os.environ.get(k)
                for k in (
                    "AZURE_CLIENT_SECRET",
                    "AZURE_CLIENT_CERTIFICATE_PATH",
                    "AZURE_KUBERNETES_TOKEN_PROXY",
                    "IDENTITY_ENDPOINT",
                    "MSI_ENDPOINT",
                )
            )
        ):
            raise ValueError("unexpected AKS workload identity")
        self.credential = WorkloadIdentityCredential(
            tenant_id=tenant,
            client_id=client,
            token_file_path=TOKEN_PATH,
            authority=AUTHORITY,
            enable_azure_proxy=False,
            logging_enable=False,
            connection_timeout=5,
            read_timeout=10,
            retry_total=1,
        )
        self.client_id = client

    def authorize(self, resource):
        if resource not in (ARM, STORAGE) and not re.fullmatch(r"api://[0-9a-f-]{36}", resource):
            raise ValueError("unapproved Azure audience")
        if resource.startswith("api://"):
            uuid_text(resource[6:])
        try:
            result = self.credential.get_token(resource.rstrip("/") + "/.default")
        except Exception:
            # Never surface SDK exception bodies to the service journal.
            raise OSError("workload identity exchange unavailable") from None
        if (
            result.expires_on <= time.time() + 30
            or not result.token
            or len(result.token) > 32768
            or not re.fullmatch(r"[A-Za-z0-9_.~+/-]+=*", result.token)
        ):
            raise ValueError("invalid workload identity response")
        return "Bearer " + result.token

    def session(self, resource=ARM):
        return build_opener(ProxyHandler({}), _NoRedirect()), {"Authorization": self.authorize(resource)}
