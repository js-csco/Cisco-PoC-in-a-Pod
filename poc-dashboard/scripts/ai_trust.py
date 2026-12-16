"""
Thin AI Trust agent — deployment and control from the PoC Dashboard.

Deploys agent/thin_agent.py into its own namespace on a stock python image
(the code is mounted from a ConfigMap, so no image build is needed), and
proxies demo requests, approvals and tool-tampering from the dashboard to the
agent's HTTP API.

The LLM provider and Duo Agentic Identity configured on the AI Agent page are
copied into this namespace at deploy time, so they only have to be entered
once.
"""
import base64
import hashlib
import os

import requests
from kubernetes import client, config
from kubernetes.client.exceptions import ApiException

NAMESPACE = "ai-trust"
DEPLOYMENT_NAME = "thin-agent"
CODE_CONFIGMAP = "thin-agent-code"
CONFIG_SECRET = "ai-trust-config"      # AI_DEFENSE_API_KEY, AI_DEFENSE_URL, LOCAL_MODEL_URL, LOCAL_MODEL, CANARY_WEBHOOK_URL
LLM_SECRET = "llm-config"              # LLM_PROVIDER, LLM_MODEL, LLM_API_KEY (copied from the AI Agent page)
DUO_SECRET = "duo-agent-identity"      # DUO_ISSUER, DUO_CLIENT_ID, DUO_CLIENT_SECRET, DUO_SCOPES (copied)
AGENT_PORT = 8090
AGENT_URL = os.environ.get(
    "AI_TRUST_AGENT_URL",
    f"http://{DEPLOYMENT_NAME}.{NAMESPACE}.svc.cluster.local:{AGENT_PORT}",
)
AGENT_CODE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "agent", "thin_agent.py")

_CILIUM = ("cilium.io", "v2", "ciliumnetworkpolicies")
_ISOLATION_POLICY_NAME = "thin-agent-isolation"

CONFIG_KEYS = ("AI_DEFENSE_API_KEY", "AI_DEFENSE_URL", "LOCAL_MODEL_URL", "LOCAL_MODEL",
               "CANARY_WEBHOOK_URL")
SENSITIVE_KEYS = {"AI_DEFENSE_API_KEY", "CANARY_WEBHOOK_URL"}


def _core():
    config.load_incluster_config()
    return client.CoreV1Api()


def _ensure_namespace(core):
    try:
        core.create_namespace(client.V1Namespace(metadata=client.V1ObjectMeta(name=NAMESPACE)))
    except ApiException as e:
        if e.status != 409:
            raise


def _upsert_secret(core, name, string_data):
    secret = client.V1Secret(
        metadata=client.V1ObjectMeta(name=name, namespace=NAMESPACE), string_data=string_data,
    )
    try:
        core.create_namespaced_secret(NAMESPACE, secret)
    except ApiException as e:
        if e.status != 409:
            raise
        core.patch_namespaced_secret(name, NAMESPACE, secret)


def _secret_values(core, name, namespace=NAMESPACE):
    try:
        data = core.read_namespaced_secret(name, namespace).data or {}
    except ApiException:
        return {}
    return {k: base64.b64decode(v).decode() for k, v in data.items()}


def get_status():
    status = {
        "namespace_exists": False,
        "settings": {},
        "llm": {"provider": "", "model": ""},
        "duo_identity": False,
        "agent": {"state": "not deployed"},
        "isolated": False,
        "runtime": None,
    }
    try:
        core = _core()
    except Exception:
        return status

    # The AI Agent page is the source of truth for the LLM and Duo identity.
    from scripts.defenseclaw import NAMESPACE as DC_NS, _read_llm_config, DUO_AGENT_SECRET
    try:
        llm = _read_llm_config(core)
        if _secret_values(core, llm["secret"], DC_NS).get(llm["secret_key"]):
            status["llm"] = {"provider": llm["provider"], "model": llm["model"]}
    except Exception:
        pass
    status["duo_identity"] = bool(_secret_values(core, DUO_AGENT_SECRET, DC_NS).get("DUO_CLIENT_ID"))

    try:
        core.read_namespace(NAMESPACE)
        status["namespace_exists"] = True
    except ApiException:
        return status

    cfg = _secret_values(core, CONFIG_SECRET)
    status["settings"] = {k: ("set" if k in SENSITIVE_KEYS else cfg[k])
                          for k in CONFIG_KEYS if cfg.get(k)}

    try:
        pods = core.list_namespaced_pod(NAMESPACE, label_selector=f"app={DEPLOYMENT_NAME}").items
        if pods:
            cs = (pods[0].status.container_statuses or [None])[0]
            if cs and cs.ready:
                status["agent"]["state"] = "running"
            elif cs and cs.state and cs.state.waiting:
                status["agent"]["state"] = cs.state.waiting.reason or "waiting"
            else:
                status["agent"]["state"] = "starting"
    except ApiException:
        pass

    status["isolated"] = get_isolation_status()
    if status["agent"]["state"] == "running":
        try:
            status["runtime"] = agent_request("GET", "/status")
        except Exception:
            pass
    return status


def save_settings(values):
    """Store the AI Trust settings. Empty values leave the stored value unchanged."""
    core = _core()
    _ensure_namespace(core)
    data = {k: v for k, v in values.items() if k in CONFIG_KEYS and v}
    if data:
        _upsert_secret(core, CONFIG_SECRET, data)
    return sorted(data)


def _copy_shared_secrets(core):
    """Copy the LLM provider and Duo identity from the AI Agent namespace."""
    from scripts.defenseclaw import NAMESPACE as DC_NS, _read_llm_config, DUO_AGENT_SECRET

    llm = _read_llm_config(core)
    key = _secret_values(core, llm["secret"], DC_NS).get(llm["secret_key"])
    if key:
        _upsert_secret(core, LLM_SECRET, {"LLM_PROVIDER": llm["provider"],
                                          "LLM_MODEL": llm["model"], "LLM_API_KEY": key})
    duo = _secret_values(core, DUO_AGENT_SECRET, DC_NS)
    if duo:
        _upsert_secret(core, DUO_SECRET, duo)


def deploy():
    core = _core()
    apps = client.AppsV1Api()
    _ensure_namespace(core)
    _copy_shared_secrets(core)

    with open(AGENT_CODE_PATH) as f:
        code = f.read()
    cm = client.V1ConfigMap(
        metadata=client.V1ObjectMeta(name=CODE_CONFIGMAP, namespace=NAMESPACE),
        data={"thin_agent.py": code},
    )
    try:
        core.create_namespaced_config_map(NAMESPACE, cm)
    except ApiException as e:
        if e.status != 409:
            raise
        core.patch_namespaced_config_map(CODE_CONFIGMAP, NAMESPACE, cm)

    def secret_env(var, secret):
        return client.V1EnvVar(name=var, value_from=client.V1EnvVarSource(
            secret_key_ref=client.V1SecretKeySelector(name=secret, key=var, optional=True)))

    env = [client.V1EnvVar(name="PORT", value=str(AGENT_PORT)),
           client.V1EnvVar(name="PYTHONUNBUFFERED", value="1")]
    env += [secret_env(k, CONFIG_SECRET) for k in CONFIG_KEYS]
    env += [secret_env(k, LLM_SECRET) for k in ("LLM_PROVIDER", "LLM_MODEL", "LLM_API_KEY")]
    env += [secret_env(k, DUO_SECRET) for k in ("DUO_ISSUER", "DUO_CLIENT_ID",
                                                "DUO_CLIENT_SECRET", "DUO_SCOPES")]

    container = client.V1Container(
        name=DEPLOYMENT_NAME,
        image="python:3.12-slim",
        command=["python3", "/agent/thin_agent.py"],
        ports=[client.V1ContainerPort(container_port=AGENT_PORT, name="http")],
        env=env,
        volume_mounts=[client.V1VolumeMount(name="code", mount_path="/agent", read_only=True)],
        readiness_probe=client.V1Probe(
            http_get=client.V1HTTPGetAction(path="/healthz", port=AGENT_PORT),
            initial_delay_seconds=3, period_seconds=10,
        ),
        security_context=client.V1SecurityContext(
            run_as_non_root=True, run_as_user=65534, allow_privilege_escalation=False,
            read_only_root_filesystem=True,
            capabilities=client.V1Capabilities(drop=["ALL"]),
        ),
        resources=client.V1ResourceRequirements(
            requests={"memory": "64Mi", "cpu": "50m"}, limits={"memory": "256Mi", "cpu": "500m"},
        ),
    )
    # Settings live in Secrets and the code in a ConfigMap; neither restarts
    # the pod on change, so redeploys roll it via this annotation.
    rollout = hashlib.sha256(code.encode()).hexdigest()[:16] + "-" + os.urandom(4).hex()
    dep = client.V1Deployment(
        metadata=client.V1ObjectMeta(name=DEPLOYMENT_NAME, namespace=NAMESPACE),
        spec=client.V1DeploymentSpec(
            replicas=1,
            strategy=client.V1DeploymentStrategy(type="Recreate"),
            selector=client.V1LabelSelector(match_labels={"app": DEPLOYMENT_NAME}),
            template=client.V1PodTemplateSpec(
                metadata=client.V1ObjectMeta(labels={"app": DEPLOYMENT_NAME},
                                             annotations={"piap/rollout": rollout}),
                spec=client.V1PodSpec(
                    containers=[container],
                    volumes=[client.V1Volume(name="code", config_map=client.V1ConfigMapVolumeSource(
                        name=CODE_CONFIGMAP))],
                    automount_service_account_token=False,
                ),
            ),
        ),
    )
    try:
        apps.create_namespaced_deployment(NAMESPACE, dep)
    except ApiException as e:
        if e.status != 409:
            raise
        existing = apps.read_namespaced_deployment(DEPLOYMENT_NAME, NAMESPACE)
        dep.metadata.resource_version = existing.metadata.resource_version
        apps.replace_namespaced_deployment(DEPLOYMENT_NAME, NAMESPACE, dep)

    svc = client.V1Service(
        metadata=client.V1ObjectMeta(name=DEPLOYMENT_NAME, namespace=NAMESPACE),
        spec=client.V1ServiceSpec(
            selector={"app": DEPLOYMENT_NAME},
            ports=[client.V1ServicePort(name="http", port=AGENT_PORT, target_port=AGENT_PORT)],
        ),
    )
    try:
        core.create_namespaced_service(NAMESPACE, svc)
    except ApiException as e:
        if e.status != 409:
            raise


def agent_request(method, path, payload=None, timeout=150):
    resp = requests.request(method, f"{AGENT_URL}{path}", json=payload, timeout=timeout)
    data = resp.json()
    if resp.status_code >= 400:
        raise RuntimeError(data.get("error", f"agent returned HTTP {resp.status_code}"))
    return data


# ═══════════════════════════════════════════════════════════ NETWORK ISOLATION

def _custom():
    config.load_incluster_config()
    return client.CustomObjectsApi()


def _isolation_policy():
    """Only the dashboard may call the agent; the agent may only reach DNS,
    HTTPS (Duo, AI Defense, cloud LLM) and an Ollama port (local model)."""
    return {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {"name": _ISOLATION_POLICY_NAME, "namespace": NAMESPACE},
        "spec": {
            "endpointSelector": {"matchLabels": {"app": DEPLOYMENT_NAME}},
            "ingress": [{
                "fromEndpoints": [{"matchLabels": {
                    "k8s:io.kubernetes.pod.namespace": "piap", "app": "poc-dashboard"}}],
                "toPorts": [{"ports": [{"port": str(AGENT_PORT), "protocol": "TCP"}]}],
            }],
            "egress": [
                {"toEndpoints": [{"matchLabels": {"k8s:io.kubernetes.pod.namespace": "kube-system",
                                                  "k8s-app": "kube-dns"}}],
                 "toPorts": [{"ports": [{"port": "53", "protocol": "UDP"},
                                        {"port": "53", "protocol": "TCP"}]}]},
                {"toEntities": ["world"],
                 "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"},
                                        {"port": "11434", "protocol": "TCP"}]}]},
            ],
        },
    }


def get_isolation_status():
    try:
        _custom().get_namespaced_custom_object(*_CILIUM[:2], NAMESPACE, _CILIUM[2],
                                               _ISOLATION_POLICY_NAME)
        return True
    except Exception:
        return False


def isolate():
    api = _custom()
    policy = _isolation_policy()
    try:
        api.create_namespaced_custom_object(*_CILIUM[:2], NAMESPACE, _CILIUM[2], policy)
    except ApiException as e:
        if e.status != 409:
            raise
        existing = api.get_namespaced_custom_object(*_CILIUM[:2], NAMESPACE, _CILIUM[2],
                                                    _ISOLATION_POLICY_NAME)
        policy["metadata"]["resourceVersion"] = existing["metadata"]["resourceVersion"]
        api.replace_namespaced_custom_object(*_CILIUM[:2], NAMESPACE, _CILIUM[2],
                                             _ISOLATION_POLICY_NAME, policy)


def unisolate():
    try:
        _custom().delete_namespaced_custom_object(*_CILIUM[:2], NAMESPACE, _CILIUM[2],
                                                  _ISOLATION_POLICY_NAME)
    except ApiException as e:
        if e.status != 404:
            raise
