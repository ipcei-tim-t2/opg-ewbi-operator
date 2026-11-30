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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func newQuotaTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	sch := runtime.NewScheme()
	require.NoError(t, v1beta1.AddToScheme(sch))
	return sch
}

func makeHostZone(namespace, name, fedCtxID, zoneID string, status v1beta1.AvailabilityZoneStatus) *v1beta1.AvailabilityZone {
	return &v1beta1.AvailabilityZone{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: v1beta1.AvailabilityZoneSpec{
			RelationType:        string(v1beta1.FederationRelationHost),
			FederationContextId: fedCtxID,
			ZoneId:              zoneID,
		},
		Status: status,
	}
}

func makeHostAppDeploy(namespace, name, fedCtxID, zoneID, appID, appInstID, flavourID, consumption string, state v1beta1.ApplicationDeploymentState) *v1beta1.ApplicationDeployment {
	return &v1beta1.ApplicationDeployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: v1beta1.ApplicationDeploymentSpec{
			RelationType:        string(v1beta1.FederationRelationHost),
			FederationContextId: fedCtxID,
			AppId:               appID,
			AppInstanceId:       appInstID,
			ZoneId:              zoneID,
			AppProviderId:       "provider_a",
			AppDetails: &v1beta1.AppDetails{
				AppVersion: "1.0.0",
				ZoneInfo: &v1beta1.ZoneInfo{
					FlavourId:           flavourID,
					ResourceConsumption: consumption,
				},
			},
		},
		Status: v1beta1.ApplicationDeploymentStatus{
			AppInstanceInfo: v1beta1.AppInstanceInfo{
				AppInstanceState: state,
			},
		},
	}
}

func TestValidateApplicationDeployment(t *testing.T) {
	ctx := context.Background()
	const (
		ns       = "partner-a"
		fedCtxID = "ctx-partner-a"
		zoneID   = "zone-milano"
		appID    = "app_demo_01"
		artID    = "11111111-1111-1111-1111-111111111111"
	)

	t.Run("Backward compatible when zone is missing or omits limits and flavours", func(t *testing.T) {
		sch := newQuotaTestScheme(t)
		candidate := makeHostAppDeploy(ns, "dep-new", fedCtxID, zoneID, appID, "inst_new_001", FlavourNotSpecified, ResourceConsumptionAvoid, "")
		emptyZone := makeHostZone(ns, "az-empty", fedCtxID, zoneID, v1beta1.AvailabilityZoneStatus{
			State: v1beta1.ZoneStateAvailable,
		})

		cNoZone := fake.NewClientBuilder().WithScheme(sch).WithObjects(candidate).Build()
		require.NoError(t, ValidateApplicationDeployment(ctx, cNoZone, candidate))

		cEmptyZone := fake.NewClientBuilder().WithScheme(sch).WithObjects(candidate, emptyZone).Build()
		require.NoError(t, ValidateApplicationDeployment(ctx, cEmptyZone, candidate))
	})

	t.Run("Rejects unsupported flavourId when FlavoursSupported is populated", func(t *testing.T) {
		sch := newQuotaTestScheme(t)
		zone := makeHostZone(ns, "az-flavour", fedCtxID, zoneID, v1beta1.AvailabilityZoneStatus{
			State: v1beta1.ZoneStateAvailable,
			FlavoursSupported: []v1beta1.FlavourSupported{
				{FlavourId: "small", CpuArchType: "ISA_X86_64", NumCPU: 2, MemorySize: 2048, StorageSize: 10},
			},
		})
		candidate := makeHostAppDeploy(ns, "dep-bad-flv", fedCtxID, zoneID, appID, "inst_bad_001", "xlarge", ResourceConsumptionAvoid, "")
		c := fake.NewClientBuilder().WithScheme(sch).WithObjects(zone, candidate).Build()

		err := ValidateApplicationDeployment(ctx, c, candidate)
		var vErr *ViolationError
		require.ErrorAs(t, err, &vErr)
		assert.Equal(t, ReasonFlavourNotSupported, vErr.Reason)
	})

	t.Run("Resolves NOT_SPECIFIED from ApplicationOnboarding and Artefact and enforces active usage", func(t *testing.T) {
		sch := newQuotaTestScheme(t)
		zone := makeHostZone(ns, "az-quota", fedCtxID, zoneID, v1beta1.AvailabilityZoneStatus{
			State: v1beta1.ZoneStateAvailable,
			ComputeResourceQuotaLimits: []v1beta1.ComputeResourceInfo{
				{CpuArchType: "ISA_X86_64", NumCPU: "3", Memory: 4096},
			},
		})
		artefact := &v1beta1.Artefact{
			ObjectMeta: metav1.ObjectMeta{Name: "art-1", Namespace: ns},
			Spec: v1beta1.ArtefactSpec{
				RelationType:        string(v1beta1.FederationRelationHost),
				FederationContextId: fedCtxID,
				ArtefactId:          artID,
				ArtefactBody: &v1beta1.ArtefactBody{
					ComponentSpec: []v1beta1.ComponentSpec{
						{
							ComponentName:  "web_comp",
							NumOfInstances: 2,
							ComputeResourceProfile: &v1beta1.ComputeResourceProfile{
								CPUArchType: "ISA_X86_64",
								NumCPU:      "500m", // 2 * 500m = 1000m = 1 CPU per deployment
								Memory:      1024,   // 2 * 1024 = 2048 MiB per deployment
							},
						},
					},
				},
			},
		}
		onboard := &v1beta1.ApplicationOnboarding{
			ObjectMeta: metav1.ObjectMeta{Name: "onb-1", Namespace: ns},
			Spec: v1beta1.ApplicationOnboardingSpec{
				RelationType:        string(v1beta1.FederationRelationHost),
				FederationContextId: fedCtxID,
				AppInfo: &v1beta1.AppInfo{
					AppId:             appID,
					AppComponentSpecs: []v1beta1.AppComponentSpec{{ArtefactId: artID}},
				},
			},
		}

		// Active READY consumes 1 CPU / 2048 MiB. FAILED & deleting deployments must be ignored.
		activeReady := makeHostAppDeploy(ns, "dep-ready", fedCtxID, zoneID, appID, "inst_r_01", FlavourNotSpecified, ResourceConsumptionAvoid, v1beta1.ApplicationDeploymentStateReady)
		failedOld := makeHostAppDeploy(ns, "dep-failed", fedCtxID, zoneID, appID, "inst_f_01", FlavourNotSpecified, ResourceConsumptionAvoid, v1beta1.ApplicationDeploymentStateFailed)
		now := metav1.NewTime(time.Now())
		deletingOld := makeHostAppDeploy(ns, "dep-del", fedCtxID, zoneID, appID, "inst_d_01", FlavourNotSpecified, ResourceConsumptionAvoid, v1beta1.ApplicationDeploymentStateReady)
		deletingOld.DeletionTimestamp = &now
		deletingOld.Finalizers = []string{v1beta1.ApplicationDeploymentFinalizer}

		candidate2 := makeHostAppDeploy(ns, "dep-2", fedCtxID, zoneID, appID, "inst_02", FlavourNotSpecified, ResourceConsumptionAvoid, "")
		// Total if candidate2 admitted = 2 CPU / 4096 MiB <= 3 CPU / 4096 MiB -> fits!
		cFit := fake.NewClientBuilder().WithScheme(sch).WithObjects(zone, artefact, onboard, activeReady, failedOld, deletingOld, candidate2).Build()
		require.NoError(t, ValidateApplicationDeployment(ctx, cFit, candidate2))

		// Now mark candidate2 as PENDING and submit candidate3 (needs 1 CPU / 2048 MiB -> 6144 MiB > 4096 MiB -> reject!).
		candidate2.Status.AppInstanceInfo.AppInstanceState = v1beta1.ApplicationDeploymentStatePending
		candidate3 := makeHostAppDeploy(ns, "dep-3", fedCtxID, zoneID, appID, "inst_03", FlavourNotSpecified, ResourceConsumptionAvoid, "")
		cOver := fake.NewClientBuilder().WithScheme(sch).WithObjects(zone, artefact, onboard, activeReady, candidate2, candidate3).Build()

		err := ValidateApplicationDeployment(ctx, cOver, candidate3)
		var vErr *ViolationError
		require.ErrorAs(t, err, &vErr)
		assert.Equal(t, ReasonZoneQuotaExceeded, vErr.Reason)
	})

	t.Run("Rejects NOT_SPECIFIED deployment missing onboarding/artefact when zone enforces quota", func(t *testing.T) {
		sch := newQuotaTestScheme(t)
		zone := makeHostZone(ns, "az-strict", fedCtxID, zoneID, v1beta1.AvailabilityZoneStatus{
			State: v1beta1.ZoneStateAvailable,
			ComputeResourceQuotaLimits: []v1beta1.ComputeResourceInfo{
				{CpuArchType: "ISA_X86_64", NumCPU: "4", Memory: 8192},
			},
		})
		candidate := makeHostAppDeploy(ns, "dep-noprof", fedCtxID, zoneID, appID, "inst_np_01", FlavourNotSpecified, ResourceConsumptionAvoid, "")
		c := fake.NewClientBuilder().WithScheme(sch).WithObjects(zone, candidate).Build()

		err := ValidateApplicationDeployment(ctx, c, candidate)
		var vErr *ViolationError
		require.ErrorAs(t, err, &vErr)
		assert.Equal(t, ReasonMissingResourceSpec, vErr.Reason)
	})

	t.Run("Enforces dual-pool ResourceConsumption SHALL, FORBID, PREFER, AVOID semantics", func(t *testing.T) {
		sch := newQuotaTestScheme(t)
		// Reserved R = 2 CPU, 2048 MiB; Over-reserved Q = 2 CPU, 2048 MiB; Combined = 4 CPU, 4096 MiB.
		zone := makeHostZone(ns, "az-dual", fedCtxID, zoneID, v1beta1.AvailabilityZoneStatus{
			State: v1beta1.ZoneStateAvailable,
			ReservedComputeResources: []v1beta1.ComputeResourceInfo{
				{CpuArchType: "ISA_X86_64", NumCPU: "2", Memory: 2048},
			},
			ComputeResourceQuotaLimits: []v1beta1.ComputeResourceInfo{
				{CpuArchType: "ISA_X86_64", NumCPU: "2", Memory: 2048},
			},
			FlavoursSupported: []v1beta1.FlavourSupported{
				{FlavourId: "unit-2cpu", CpuArchType: "ISA_X86_64", NumCPU: 2, MemorySize: 2048, StorageSize: 10},
				{FlavourId: "unit-3cpu", CpuArchType: "ISA_X86_64", NumCPU: 3, MemorySize: 3072, StorageSize: 10},
			},
		})

		// 3 CPU with SHALL exceeds R=2 even though R+Q=4 -> reject.
		candShallTooBig := makeHostAppDeploy(ns, "dep-s-big", fedCtxID, zoneID, appID, "inst_s_1", "unit-3cpu", ResourceConsumptionShall, "")
		c1 := fake.NewClientBuilder().WithScheme(sch).WithObjects(zone, candShallTooBig).Build()
		var vErr *ViolationError
		require.ErrorAs(t, ValidateApplicationDeployment(ctx, c1, candShallTooBig), &vErr)
		assert.Equal(t, ReasonZoneQuotaExceeded, vErr.Reason)

		// 3 CPU with FORBID exceeds Q=2 even though R+Q=4 -> reject.
		candForbidTooBig := makeHostAppDeploy(ns, "dep-f-big", fedCtxID, zoneID, appID, "inst_f_1", "unit-3cpu", ResourceConsumptionForbid, "")
		c2 := fake.NewClientBuilder().WithScheme(sch).WithObjects(zone, candForbidTooBig).Build()
		require.ErrorAs(t, ValidateApplicationDeployment(ctx, c2, candForbidTooBig), &vErr)
		assert.Equal(t, ReasonZoneQuotaExceeded, vErr.Reason)

		// 3 CPU with PREFER uses R=2 + spills 1 into Q=2 -> fit!
		candPrefer := makeHostAppDeploy(ns, "dep-pref", fedCtxID, zoneID, appID, "inst_p_1", "unit-3cpu", ResourceConsumptionPrefer, "")
		c3 := fake.NewClientBuilder().WithScheme(sch).WithObjects(zone, candPrefer).Build()
		require.NoError(t, ValidateApplicationDeployment(ctx, c3, candPrefer))

		// If existing AVOID uses 3 CPU (2 from Q + spills 1 into R), a subsequent SHALL needing 2 CPU has only 1 CPU left in R -> reject!
		existingAvoid := makeHostAppDeploy(ns, "dep-av-3", fedCtxID, zoneID, appID, "inst_a_1", "unit-3cpu", ResourceConsumptionAvoid, v1beta1.ApplicationDeploymentStateReady)
		candShall2 := makeHostAppDeploy(ns, "dep-s-2", fedCtxID, zoneID, appID, "inst_s_2", "unit-2cpu", ResourceConsumptionShall, "")
		c4 := fake.NewClientBuilder().WithScheme(sch).WithObjects(zone, existingAvoid, candShall2).Build()
		require.ErrorAs(t, ValidateApplicationDeployment(ctx, c4, candShall2), &vErr)
		assert.Equal(t, ReasonZoneQuotaExceeded, vErr.Reason)
	})

	t.Run("Rejects GPU demand on non-GPU zone and incompatible CPU architecture", func(t *testing.T) {
		sch := newQuotaTestScheme(t)
		zone := makeHostZone(ns, "az-nogpu", fedCtxID, zoneID, v1beta1.AvailabilityZoneStatus{
			State: v1beta1.ZoneStateAvailable,
			ComputeResourceQuotaLimits: []v1beta1.ComputeResourceInfo{
				{CpuArchType: "ISA_X86_64", NumCPU: "4", Memory: 8192},
			},
			FlavoursSupported: []v1beta1.FlavourSupported{
				{
					FlavourId: "gpu-small", CpuArchType: "ISA_X86_64", NumCPU: 1, MemorySize: 1024, StorageSize: 10,
					Gpu: []v1beta1.GPUResource{{GpuVendorType: "GPU_PROVIDER_NVIDIA", GpuModeName: "T4", GpuMemory: 16384, NumGPU: 1}},
				},
				{FlavourId: "arm-small", CpuArchType: "ISA_ARM_64", NumCPU: 1, MemorySize: 1024, StorageSize: 10},
			},
		})

		candGPU := makeHostAppDeploy(ns, "dep-gpu", fedCtxID, zoneID, appID, "inst_g_1", "gpu-small", ResourceConsumptionAvoid, "")
		candARM := makeHostAppDeploy(ns, "dep-arm", fedCtxID, zoneID, appID, "inst_a_1", "arm-small", ResourceConsumptionAvoid, "")
		c := fake.NewClientBuilder().WithScheme(sch).WithObjects([]client.Object{zone, candGPU, candARM}...).Build()

		var vErr *ViolationError
		require.ErrorAs(t, ValidateApplicationDeployment(ctx, c, candGPU), &vErr)
		assert.Equal(t, ReasonZoneQuotaExceeded, vErr.Reason)

		require.ErrorAs(t, ValidateApplicationDeployment(ctx, c, candARM), &vErr)
		assert.Equal(t, ReasonIncompatibleArch, vErr.Reason)
	})
}
