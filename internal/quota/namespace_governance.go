/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package quota

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/neonephos-katalis/opg-ewbi-operator/api/operator/v1beta1"
	"github.com/neonephos-katalis/opg-ewbi-operator/internal/options"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// PartnerResourceQuotaName is the name of the ResourceQuota reconciled in dedicated partner namespaces.
	PartnerResourceQuotaName = "katalis-partner-quota"

	ManagedByLabel        = "app.kubernetes.io/managed-by"
	ManagedByValue        = "opg-ewbi-operator"
	TenantGovernanceLabel = "katalis.com/tenant-governance"
	PSSManagedLabel       = "katalis.com/pss-managed"

	EnvPartnerGovernanceEnabled = "PARTNER_GOVERNANCE_ENABLED"
	EnvPartnerPSSEnforce        = "PARTNER_PSS_ENFORCE"
	EnvPartnerPSSAudit          = "PARTNER_PSS_AUDIT"
	EnvPartnerPSSWarn           = "PARTNER_PSS_WARN"
	EnvPartnerPSSVersion        = "PARTNER_PSS_VERSION"
	EnvPartnerDefaultCPU        = "PARTNER_QUOTA_DEFAULT_CPU"
	EnvPartnerDefaultMemory     = "PARTNER_QUOTA_DEFAULT_MEMORY"
	EnvPartnerDefaultPods       = "PARTNER_QUOTA_DEFAULT_PODS"

	pssEnforceLabel        = "pod-security.kubernetes.io/enforce"
	pssEnforceVersionLabel = "pod-security.kubernetes.io/enforce-version"
	pssAuditLabel          = "pod-security.kubernetes.io/audit"
	pssAuditVersionLabel   = "pod-security.kubernetes.io/audit-version"
	pssWarnLabel           = "pod-security.kubernetes.io/warn"
	pssWarnVersionLabel    = "pod-security.kubernetes.io/warn-version"
)

// GovernanceConfig controls dedicated partner namespace ResourceQuota and Pod Security Standards reconciliation.
type GovernanceConfig struct {
	Enabled             bool
	ControllerNamespace string
	PSSEnforce          string
	PSSAudit            string
	PSSWarn             string
	PSSVersion          string
	DefaultCPU          string
	DefaultMemory       string
	DefaultPods         string
}

// DefaultGovernanceConfigFromEnv builds GovernanceConfig using Helm/Kustomize defaults overridable via environment variables.
func DefaultGovernanceConfigFromEnv() GovernanceConfig {
	enabled := true
	if raw, ok := os.LookupEnv(EnvPartnerGovernanceEnabled); ok {
		if parsed, err := strconv.ParseBool(strings.TrimSpace(raw)); err == nil {
			enabled = parsed
		}
	}
	return GovernanceConfig{
		Enabled:             enabled,
		ControllerNamespace: options.GetNamespace(),
		PSSEnforce:          envOrDefault(EnvPartnerPSSEnforce, "baseline"),
		PSSAudit:            envOrDefault(EnvPartnerPSSAudit, "restricted"),
		PSSWarn:             envOrDefault(EnvPartnerPSSWarn, "restricted"),
		PSSVersion:          envOrDefault(EnvPartnerPSSVersion, "latest"),
		DefaultCPU:          envOrDefault(EnvPartnerDefaultCPU, "4"),
		DefaultMemory:       envOrDefault(EnvPartnerDefaultMemory, "8Gi"),
		DefaultPods:         envOrDefault(EnvPartnerDefaultPods, "50"),
	}
}

// SyncPartnerNamespaceGovernance reconciles Pod Security Standards (PSS) labels and a Kubernetes ResourceQuota
// exclusively on dedicated partner namespaces (skipping the operator's own release namespace).
// When zero active Host Federations remain in targetNamespace, operator-managed quotas and PSS labels are cleaned up.
//
// Optional fedOverride / zoneOverride allow callers to pass freshly mutated in-memory objects before cache propagation.
func SyncPartnerNamespaceGovernance(
	ctx context.Context,
	c client.Client,
	cfg GovernanceConfig,
	targetNamespace string,
	fedOverride *v1beta1.Federation,
	zoneOverride *v1beta1.AvailabilityZone,
) error {
	log := ctrl.Log
	if !cfg.Enabled || targetNamespace == "" {
		return nil
	}

	controllerNS := cfg.ControllerNamespace
	if controllerNS == "" {
		controllerNS = options.GetNamespace()
	}
	if targetNamespace == controllerNS {
		return nil
	}

	var fedList v1beta1.FederationList
	if err := c.List(ctx, &fedList, client.InNamespace(targetNamespace)); err != nil {
		return fmt.Errorf("failed to list federations in partner namespace %q: %w", targetNamespace, err)
	}

	mergedFeds := make(map[string]*v1beta1.Federation, len(fedList.Items)+1)
	for i := range fedList.Items {
		f := &fedList.Items[i]
		mergedFeds[f.Name] = f
	}
	if fedOverride != nil && fedOverride.Namespace == targetNamespace {
		mergedFeds[fedOverride.Name] = fedOverride
	}

	activeHostCtxIDs := make(map[string]bool)
	activeHostCount := 0
	for _, f := range mergedFeds {
		if !f.GetDeletionTimestamp().IsZero() {
			continue
		}
		if f.Spec.FederationData == nil || isGuestRelation(f.Spec.FederationData.RelationType) {
			continue
		}
		if f.Status.State == v1beta1.FederationStateFailed {
			continue
		}
		activeHostCount++
		if f.Status.FederationContextId != "" {
			activeHostCtxIDs[f.Status.FederationContextId] = true
		}
	}

	if activeHostCount == 0 {
		log.Info(">>> [Governance] Cleaning up partner namespace quota & managed PSS labels", "namespace", targetNamespace)
		return cleanupPartnerNamespaceGovernance(ctx, c, targetNamespace)
	}

	if err := reconcileNamespacePSSLabels(ctx, c, cfg, targetNamespace); err != nil {
		return err
	}

	hardLimits, err := buildPartnerQuotaHardLimits(ctx, c, cfg, targetNamespace, activeHostCtxIDs, zoneOverride)
	if err != nil {
		return err
	}
	if len(hardLimits) == 0 {
		return nil
	}

	return reconcilePartnerResourceQuota(ctx, c, targetNamespace, hardLimits)
}

func reconcileNamespacePSSLabels(ctx context.Context, c client.Client, cfg GovernanceConfig, namespace string) error {
	desiredPSS := desiredPSSMap(cfg)
	if len(desiredPSS) == 0 {
		return nil
	}

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ns corev1.Namespace
		if err := c.Get(ctx, client.ObjectKey{Name: namespace}, &ns); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("failed to get partner namespace %q for PSS labels: %w", namespace, err)
		}

		// Respect pre-existing cluster-admin PSS enforcement unless explicitly managed by this operator.
		if ns.Labels != nil {
			_, hasEnforce := ns.Labels[pssEnforceLabel]
			isManaged := ns.Labels[PSSManagedLabel] == "true"
			if hasEnforce && !isManaged {
				return nil
			}
		}

		orig := ns.DeepCopy()
		if ns.Labels == nil {
			ns.Labels = make(map[string]string)
		}

		changed := false
		for k, v := range desiredPSS {
			if ns.Labels[k] != v {
				ns.Labels[k] = v
				changed = true
			}
		}
		// Remove stale PSS keys if user cleared one of audit/warn/enforce in config while managed by operator.
		for _, k := range allManagedPSSKeys() {
			if _, keep := desiredPSS[k]; !keep {
				if _, exists := ns.Labels[k]; exists {
					delete(ns.Labels, k)
					changed = true
				}
			}
		}
		if ns.Labels[PSSManagedLabel] != "true" {
			ns.Labels[PSSManagedLabel] = "true"
			changed = true
		}

		if !changed {
			return nil
		}
		return c.Patch(ctx, &ns, client.MergeFrom(orig))
	})
}

func buildPartnerQuotaHardLimits(
	ctx context.Context,
	c client.Client,
	cfg GovernanceConfig,
	namespace string,
	activeHostCtxIDs map[string]bool,
	zoneOverride *v1beta1.AvailabilityZone,
) (corev1.ResourceList, error) {
	var zoneList v1beta1.AvailabilityZoneList
	if err := c.List(ctx, &zoneList, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("failed to list availability zones in partner namespace %q: %w", namespace, err)
	}

	mergedZones := make(map[string]*v1beta1.AvailabilityZone, len(zoneList.Items)+1)
	for i := range zoneList.Items {
		z := &zoneList.Items[i]
		mergedZones[z.Name] = z
	}
	if zoneOverride != nil && zoneOverride.Namespace == namespace {
		mergedZones[zoneOverride.Name] = zoneOverride
	}

	var totalCPUMillis, totalMemMiB, totalStorageGiB, totalNvidiaGPUs, totalAMDGPUs int64
	var anyCPU, anyMem, anyStorage bool
	seenZoneKeys := make(map[string]bool)

	for _, z := range mergedZones {
		if !z.GetDeletionTimestamp().IsZero() || isGuestRelation(z.Spec.RelationType) {
			continue
		}
		if !activeHostCtxIDs[z.Spec.FederationContextId] {
			continue
		}
		if z.Spec.ZoneId != "" {
			zoneKey := z.Spec.FederationContextId + "/" + z.Spec.ZoneId
			if seenZoneKeys[zoneKey] {
				continue
			}
			seenZoneKeys[zoneKey] = true
		}

		summary, err := AggregateZoneStatusTotal(z)
		if err != nil {
			return nil, fmt.Errorf("failed to aggregate capacity for zone %q: %w", z.Name, err)
		}
		if summary.HasCPU {
			totalCPUMillis += summary.CPUMillis
			anyCPU = true
		}
		if summary.HasMemory {
			totalMemMiB += summary.MemoryMiB
			anyMem = true
		}
		if summary.HasStorage {
			totalStorageGiB += summary.StorageGiB
			anyStorage = true
		}
		totalNvidiaGPUs += summary.NvidiaGPUs
		totalAMDGPUs += summary.AMDGPUs
	}

	hard := corev1.ResourceList{}

	if anyCPU && totalCPUMillis > 0 {
		cpuQty := *resource.NewMilliQuantity(totalCPUMillis, resource.DecimalSI)
		hard[corev1.ResourceRequestsCPU] = cpuQty
		hard[corev1.ResourceLimitsCPU] = cpuQty
	} else if strings.TrimSpace(cfg.DefaultCPU) != "" {
		cpuQty, err := resource.ParseQuantity(strings.TrimSpace(cfg.DefaultCPU))
		if err != nil {
			return nil, fmt.Errorf("invalid default partner CPU quota %q: %w", cfg.DefaultCPU, err)
		}
		hard[corev1.ResourceRequestsCPU] = cpuQty
		hard[corev1.ResourceLimitsCPU] = cpuQty
	}

	if anyMem && totalMemMiB > 0 {
		memQty := *resource.NewQuantity(totalMemMiB*1024*1024, resource.BinarySI)
		hard[corev1.ResourceRequestsMemory] = memQty
		hard[corev1.ResourceLimitsMemory] = memQty
	} else if strings.TrimSpace(cfg.DefaultMemory) != "" {
		memQty, err := resource.ParseQuantity(strings.TrimSpace(cfg.DefaultMemory))
		if err != nil {
			return nil, fmt.Errorf("invalid default partner memory quota %q: %w", cfg.DefaultMemory, err)
		}
		hard[corev1.ResourceRequestsMemory] = memQty
		hard[corev1.ResourceLimitsMemory] = memQty
	}

	if anyStorage && totalStorageGiB > 0 {
		storageQty := *resource.NewQuantity(totalStorageGiB*bytesPerGiB, resource.BinarySI)
		hard[corev1.ResourceRequestsStorage] = storageQty
	}

	if totalNvidiaGPUs > 0 {
		hard[corev1.ResourceName("requests.nvidia.com/gpu")] = *resource.NewQuantity(totalNvidiaGPUs, resource.DecimalSI)
	}
	if totalAMDGPUs > 0 {
		hard[corev1.ResourceName("requests.amd.com/gpu")] = *resource.NewQuantity(totalAMDGPUs, resource.DecimalSI)
	}

	if strings.TrimSpace(cfg.DefaultPods) != "" {
		podsQty, err := resource.ParseQuantity(strings.TrimSpace(cfg.DefaultPods))
		if err != nil {
			return nil, fmt.Errorf("invalid default partner pods quota %q: %w", cfg.DefaultPods, err)
		}
		hard[corev1.ResourcePods] = podsQty
	}

	return hard, nil
}

func reconcilePartnerResourceQuota(ctx context.Context, c client.Client, namespace string, hardLimits corev1.ResourceList) error {
	desiredLabels := map[string]string{
		ManagedByLabel:        ManagedByValue,
		TenantGovernanceLabel: "true",
	}

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var rq corev1.ResourceQuota
		err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: PartnerResourceQuotaName}, &rq)
		if err != nil {
			if apierrors.IsNotFound(err) {
				newRQ := &corev1.ResourceQuota{
					ObjectMeta: metav1.ObjectMeta{
						Name:      PartnerResourceQuotaName,
						Namespace: namespace,
						Labels:    desiredLabels,
					},
					Spec: corev1.ResourceQuotaSpec{
						Hard: hardLimits,
					},
				}
				return c.Create(ctx, newRQ)
			}
			return fmt.Errorf("failed to get ResourceQuota %s/%s: %w", namespace, PartnerResourceQuotaName, err)
		}

		orig := rq.DeepCopy()
		if rq.Labels == nil {
			rq.Labels = make(map[string]string)
		}
		labelsEqual := true
		for k, v := range desiredLabels {
			if rq.Labels[k] != v {
				rq.Labels[k] = v
				labelsEqual = false
			}
		}
		hardEqual := equality.Semantic.DeepEqual(rq.Spec.Hard, hardLimits)
		if labelsEqual && hardEqual {
			return nil
		}
		rq.Spec.Hard = hardLimits
		return c.Patch(ctx, &rq, client.MergeFrom(orig))
	})
}

func cleanupPartnerNamespaceGovernance(ctx context.Context, c client.Client, namespace string) error {
	rq := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{
			Name:      PartnerResourceQuotaName,
			Namespace: namespace,
		},
	}
	if err := c.Delete(ctx, rq); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("failed to delete partner ResourceQuota %s/%s: %w", namespace, PartnerResourceQuotaName, err)
	}

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ns corev1.Namespace
		if err := c.Get(ctx, client.ObjectKey{Name: namespace}, &ns); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("failed to get namespace %q during governance cleanup: %w", namespace, err)
		}

		if ns.Labels == nil || ns.Labels[PSSManagedLabel] != "true" {
			return nil
		}

		orig := ns.DeepCopy()
		delete(ns.Labels, PSSManagedLabel)
		for _, k := range allManagedPSSKeys() {
			delete(ns.Labels, k)
		}
		return c.Patch(ctx, &ns, client.MergeFrom(orig))
	})
}

func desiredPSSMap(cfg GovernanceConfig) map[string]string {
	version := strings.TrimSpace(cfg.PSSVersion)
	if version == "" {
		version = "latest"
	}
	res := make(map[string]string)
	if v := strings.TrimSpace(cfg.PSSEnforce); v != "" {
		res[pssEnforceLabel] = v
		res[pssEnforceVersionLabel] = version
	}
	if v := strings.TrimSpace(cfg.PSSAudit); v != "" {
		res[pssAuditLabel] = v
		res[pssAuditVersionLabel] = version
	}
	if v := strings.TrimSpace(cfg.PSSWarn); v != "" {
		res[pssWarnLabel] = v
		res[pssWarnVersionLabel] = version
	}
	return res
}

func allManagedPSSKeys() []string {
	return []string{
		pssEnforceLabel,
		pssEnforceVersionLabel,
		pssAuditLabel,
		pssAuditVersionLabel,
		pssWarnLabel,
		pssWarnVersionLabel,
	}
}

func envOrDefault(key, fallback string) string {
	if raw, ok := os.LookupEnv(key); ok {
		return strings.TrimSpace(raw)
	}
	return fallback
}
