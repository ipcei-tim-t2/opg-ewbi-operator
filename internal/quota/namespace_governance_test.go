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
	"testing"
	"time"

	"github.com/neonephos-katalis/opg-ewbi-operator/api/operator/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func newGovernanceTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	sch := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(sch))
	require.NoError(t, v1beta1.AddToScheme(sch))
	return sch
}

func makeHostFederationForGov(namespace, name, ctxID string, state v1beta1.FederationState) *v1beta1.Federation {
	return &v1beta1.Federation{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: v1beta1.FederationSpec{
			FederationData: &v1beta1.FederationData{
				RelationType:       string(v1beta1.FederationRelationHost),
				TechnologyType:     string(v1beta1.FederationTechnologyK8s),
				OrigOPFederationId: "partner-a",
				OrigOPCountryCode:  "IT",
				InitialDate:        metav1.NewTime(time.Now()),
			},
		},
		Status: v1beta1.FederationStatus{
			FederationContextId: ctxID,
			State:               state,
		},
	}
}

func TestSyncPartnerNamespaceGovernance(t *testing.T) {
	ctx := context.Background()
	defaultCfg := GovernanceConfig{
		Enabled:             true,
		ControllerNamespace: "host-system",
		PSSEnforce:          "baseline",
		PSSAudit:            "restricted",
		PSSWarn:             "restricted",
		PSSVersion:          "latest",
		DefaultCPU:          "4",
		DefaultMemory:       "8Gi",
		DefaultPods:         "50",
	}

	t.Run("Skips operator own release namespace and disabled mode", func(t *testing.T) {
		sch := newGovernanceTestScheme(t)
		sysNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "host-system"}}
		fed := makeHostFederationForGov("host-system", "fed-sys", "ctx-sys", v1beta1.FederationStateAvailable)

		c := fake.NewClientBuilder().WithScheme(sch).WithObjects(sysNS, fed).Build()
		require.NoError(t, SyncPartnerNamespaceGovernance(ctx, c, defaultCfg, "host-system", nil, nil))

		var rq corev1.ResourceQuota
		err := c.Get(ctx, types.NamespacedName{Namespace: "host-system", Name: PartnerResourceQuotaName}, &rq)
		assert.True(t, apierrors.IsNotFound(err), "ResourceQuota must NOT be created in system namespace")

		var updatedNS corev1.Namespace
		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: "host-system"}, &updatedNS))
		assert.Empty(t, updatedNS.Labels[pssEnforceLabel])

		// Disabled config on dedicated namespace also skips cleanly.
		partnerNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "partner-a"}}
		fedPartner := makeHostFederationForGov("partner-a", "fed-pa", "ctx-pa", v1beta1.FederationStateAvailable)
		disabledCfg := defaultCfg
		disabledCfg.Enabled = false
		c2 := fake.NewClientBuilder().WithScheme(sch).WithObjects(partnerNS, fedPartner).Build()
		require.NoError(t, SyncPartnerNamespaceGovernance(ctx, c2, disabledCfg, "partner-a", nil, nil))
		err = c2.Get(ctx, types.NamespacedName{Namespace: "partner-a", Name: PartnerResourceQuotaName}, &rq)
		assert.True(t, apierrors.IsNotFound(err))
	})

	t.Run("Applies default ResourceQuota and PSS labels then updates from zone limits and cleans up on deletion", func(t *testing.T) {
		sch := newGovernanceTestScheme(t)
		partnerNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "partner-a"}}
		fed := makeHostFederationForGov("partner-a", "fed-pa", "ctx-pa", v1beta1.FederationStateAvailable)

		c := fake.NewClientBuilder().WithScheme(sch).WithObjects(partnerNS, fed).Build()

		// Step 1: No zones yet -> creates default ResourceQuota + PSS labels.
		require.NoError(t, SyncPartnerNamespaceGovernance(ctx, c, defaultCfg, "partner-a", nil, nil))

		var nsAfter corev1.Namespace
		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: "partner-a"}, &nsAfter))
		assert.Equal(t, "baseline", nsAfter.Labels[pssEnforceLabel])
		assert.Equal(t, "restricted", nsAfter.Labels[pssAuditLabel])
		assert.Equal(t, "restricted", nsAfter.Labels[pssWarnLabel])
		assert.Equal(t, "true", nsAfter.Labels[PSSManagedLabel])

		var rq corev1.ResourceQuota
		require.NoError(t, c.Get(ctx, types.NamespacedName{Namespace: "partner-a", Name: PartnerResourceQuotaName}, &rq))
		assert.Equal(t, resource.MustParse("4"), rq.Spec.Hard[corev1.ResourceLimitsCPU])
		assert.Equal(t, resource.MustParse("8Gi"), rq.Spec.Hard[corev1.ResourceLimitsMemory])
		assert.Equal(t, resource.MustParse("50"), rq.Spec.Hard[corev1.ResourcePods])

		// Step 2: Add AvailabilityZone with reserved (2 CPU, 2048 MiB) + over-reserved quota (6 CPU, 6144 MiB, 100 GiB storage, 1 Nvidia GPU).
		zone := makeHostZone("partner-a", "az-pa", "ctx-pa", "zone-milano", v1beta1.AvailabilityZoneStatus{
			State: v1beta1.ZoneStateAvailable,
			ReservedComputeResources: []v1beta1.ComputeResourceInfo{
				{CpuArchType: "ISA_X86_64", NumCPU: "2", Memory: 2048},
			},
			ComputeResourceQuotaLimits: []v1beta1.ComputeResourceInfo{
				{
					CpuArchType: "ISA_X86_64",
					NumCPU:      "6",
					Memory:      6144,
					DiskStorage: 100,
					Gpu: []v1beta1.GPUResource{
						{GpuVendorType: "GPU_PROVIDER_NVIDIA", GpuModeName: "L4", GpuMemory: 24576, NumGPU: 1},
					},
				},
			},
		})
		require.NoError(t, c.Create(ctx, zone))
		require.NoError(t, SyncPartnerNamespaceGovernance(ctx, c, defaultCfg, "partner-a", nil, nil))

		require.NoError(t, c.Get(ctx, types.NamespacedName{Namespace: "partner-a", Name: PartnerResourceQuotaName}, &rq))
		cpuQty := rq.Spec.Hard[corev1.ResourceLimitsCPU]
		memQty := rq.Spec.Hard[corev1.ResourceLimitsMemory]
		storageQty := rq.Spec.Hard[corev1.ResourceRequestsStorage]
		gpuQty := rq.Spec.Hard[corev1.ResourceName("requests.nvidia.com/gpu")]
		assert.Zero(t, cpuQty.Cmp(resource.MustParse("8")))
		assert.Zero(t, memQty.Cmp(resource.MustParse("8192Mi")))
		assert.Zero(t, storageQty.Cmp(resource.MustParse("100Gi")))
		assert.Zero(t, gpuQty.Cmp(resource.MustParse("1")))

		// Step 3: Deleting last Host Federation removes managed ResourceQuota and managed PSS labels.
		now := metav1.NewTime(time.Now())
		fed.DeletionTimestamp = &now
		require.NoError(t, SyncPartnerNamespaceGovernance(ctx, c, defaultCfg, "partner-a", fed, nil))

		err := c.Get(ctx, types.NamespacedName{Namespace: "partner-a", Name: PartnerResourceQuotaName}, &rq)
		assert.True(t, apierrors.IsNotFound(err), "ResourceQuota must be cleaned up once last Host federation is removed")

		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: "partner-a"}, &nsAfter))
		assert.Empty(t, nsAfter.Labels[pssEnforceLabel])
		assert.Empty(t, nsAfter.Labels[PSSManagedLabel])
	})

	t.Run("Respects pre-existing admin PSS labels without katalis.com/pss-managed", func(t *testing.T) {
		sch := newGovernanceTestScheme(t)
		adminNS := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: "partner-admin-pss",
				Labels: map[string]string{
					pssEnforceLabel: "restricted",
				},
			},
		}
		fed := makeHostFederationForGov("partner-admin-pss", "fed-admin", "ctx-admin", v1beta1.FederationStateAvailable)

		c := fake.NewClientBuilder().WithScheme(sch).WithObjects(adminNS, fed).Build()
		require.NoError(t, SyncPartnerNamespaceGovernance(ctx, c, defaultCfg, "partner-admin-pss", nil, nil))

		var nsAfter corev1.Namespace
		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: "partner-admin-pss"}, &nsAfter))
		assert.Equal(t, "restricted", nsAfter.Labels[pssEnforceLabel])
		assert.Empty(t, nsAfter.Labels[PSSManagedLabel])

		// Even on federation cleanup, admin's own PSS label is preserved.
		fed.Status.State = v1beta1.FederationStateFailed
		require.NoError(t, SyncPartnerNamespaceGovernance(ctx, c, defaultCfg, "partner-admin-pss", fed, nil))
		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: "partner-admin-pss"}, &nsAfter))
		assert.Equal(t, "restricted", nsAfter.Labels[pssEnforceLabel])
	})
}
