# External Secrets Operator (ESO) Integration

This guide describes how to integrate an enterprise Secret Manager with `opg-ewbi-operator` using [External Secrets Operator (ESO)](https://external-secrets.io/) (Issue #94).

## Overview

The operator reads standard Kubernetes `Secret` objects and has no Go dependencies on any vendor Secret Manager SDK. Operators can deploy ESO alongside the Federation Manager to pull and rotate credentials from their existing backend (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager, etc.) without hardcoding secrets in kubeconfig manifests or Git.

This integration supports OIDC `client_credentials` authentication introduced in Issue #93 as well as any other credentials managed on the cluster (such as image registry, artefact, or REST API credentials).

## How It Works

1. A `SecretStore` defines **where** to fetch secrets and **how** ESO authenticates to the operator's Secret Manager (for example, using a Kubernetes `ServiceAccount` role).
2. An `ExternalSecret` defines **which** remote key to fetch and the `refreshInterval` used to keep it in sync.
3. ESO writes the value into a Kubernetes `Secret` using one of two patterns supported by the operator:
   - **Merge into the existing kubeconfig Secret (`creationPolicy: Merge`):** injects a sibling `client-secret` key directly into `host-kubeconfig-oidc` without modifying the `kubeconfig` data itself.
   - **Separate Secret reference:** writes `client-secret` into a dedicated Secret and references it from the kubeconfig `auth-provider.config` via `client-secret-name` and `client-secret-key`.
4. When the secret is rotated in the backend, ESO updates the cluster `Secret` on the next `refreshInterval`. The Federation Manager reads the updated value on the next token refresh with no pod restart required.

## Prerequisites

- External Secrets Operator installed in the cluster. If not already present, install it via Helm:

  ```bash
  helm repo add external-secrets https://charts.external-secrets.io
  helm repo update
  helm install external-secrets external-secrets/external-secrets -n external-secrets --create-namespace
  ```
- A `ServiceAccount` (e.g. `external-secrets-sa`) and corresponding IAM/auth role configured in the operator's Secret Manager with read access to the federation secret path.
- An existing OIDC kubeconfig `Secret` (e.g. `host-kubeconfig-oidc` in namespace `guest`) when using `creationPolicy: Merge`.

## Usage

Apply the sample `SecretStore` and `ExternalSecret` from [`config/samples/k8s/externalsecret_sample.yaml`](../config/samples/k8s/externalsecret_sample.yaml) after adapting the server endpoint, role, and remote secret key to your environment:

```bash
kubectl apply -f config/samples/k8s/externalsecret_sample.yaml
```

Verify that ESO has synchronized the secret:

```bash
kubectl -n guest get externalsecret host-kubeconfig-oidc-sync
```

Once `STATUS` reports `SecretSynced` and `READY` is `True`, the `client-secret` key is available inside `host-kubeconfig-oidc`.

## Switching Secret Manager Providers

Only `SecretStore.spec.provider` changes between backends; the `ExternalSecret` definition and the Federation Manager configuration stay the same.

**HashiCorp Vault** (full example in `externalsecret_sample.yaml`):

```yaml
spec:
  provider:
    vault:
      server: "https://vault.internal.telco-operator.com"
      path: "secret"
      version: "v2"
      auth:
        kubernetes:
          mountPath: "kubernetes"
          role: "eso-federation-role"
          serviceAccountRef:
            name: "external-secrets-sa"
```

**AWS Secrets Manager:**

```yaml
spec:
  provider:
    aws:
      service: SecretsManager
      region: eu-south-1
      auth:
        jwt:
          serviceAccountRef:
            name: "external-secrets-sa"
```

**Azure Key Vault:**

```yaml
spec:
  provider:
    azurekv:
      vaultUrl: "https://<vault-name>.vault.azure.net"
      authType: WorkloadIdentity
      serviceAccountRef:
        name: "external-secrets-sa"
```

**GCP Secret Manager:**

```yaml
spec:
  provider:
    gcpsm:
      projectID: "<gcp-project-id>"
      auth:
        workloadIdentity:
          serviceAccountRef:
            name: "external-secrets-sa"
```

## Coexistence with RFC 7523 Workload Identity

Operators whose Host IdP supports RFC 7523 federated client authentication (`client-assertion-token-file` with projected Kubernetes ServiceAccount tokens) do not need a `client-secret` for Kubernetes API authentication. ESO remains useful for:

- Operators whose Host IdP still relies on OAuth2 `client_credentials` (`client_id` + `client_secret`).
- Other credentials required in the federation namespace (container registry/artefact pull secrets, REST API credentials, TLS certificates).
