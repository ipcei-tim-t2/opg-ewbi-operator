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

package controller

import (
	"context"
	"testing"
	"time"

	"github.com/neonephos-katalis/opg-ewbi-operator/api/operator/v1beta1"
	"github.com/neonephos-katalis/opg-ewbi-operator/internal/quota"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestApplicationDeploymentReconciler_QuotaAndFlavourValidation(t *testing.T) {
	ctx := context.Background()
	const (
		ns       = "partner-a"
		fedCtxID = "ctx-partner-a"
		zoneID   = "zone-roma"
		appID    = "app_quota_test"
		artID    = "22222222-2222-2222-2222-222222222222"
	)

	newScheme := func() *runtime.Scheme {
		sch := runtime.NewScheme()
		require.NoError(t, corev1.AddToScheme(sch))
		require.NoError(t, v1beta1.AddToScheme(sch))
		return sch
	}

	availableHostFed := &v1beta1.Federation{
		ObjectMeta: metav1.ObjectMeta{Name: "fed-host", Namespace: ns},
		Spec: v1beta1.FederationSpec{
			FederationData: &v1beta1.FederationData{
				RelationType:   string(v1beta1.FederationRelationHost),
				TechnologyType: string(v1beta1.FederationTechnologyK8s),
				InitialDate:    metav1.NewTime(time.Now()),
			},
		},
		Status: v1beta1.FederationStatus{
			FederationContextId: fedCtxID,
			State:               v1beta1.FederationStateAvailable,
		},
	}

	artefact := &v1beta1.Artefact{
		ObjectMeta: metav1.ObjectMeta{Name: "art-web", Namespace: ns},
		Spec: v1beta1.ArtefactSpec{
			RelationType:        string(v1beta1.FederationRelationHost),
			FederationContextId: fedCtxID,
			ArtefactId:          artID,
			ArtefactBody: &v1beta1.ArtefactBody{
				ComponentSpec: []v1beta1.ComponentSpec{
					{
						ComponentName:  "web_comp",
						NumOfInstances: 1,
						ComputeResourceProfile: &v1beta1.ComputeResourceProfile{
							CPUArchType: "ISA_X86_64",
							NumCPU:      "2",
							Memory:      2048,
						},
					},
				},
			},
		},
	}

	onboarding := &v1beta1.ApplicationOnboarding{
		ObjectMeta: metav1.ObjectMeta{Name: "onb-web", Namespace: ns},
		Spec: v1beta1.ApplicationOnboardingSpec{
			RelationType:        string(v1beta1.FederationRelationHost),
			FederationContextId: fedCtxID,
			AppInfo: &v1beta1.AppInfo{
				AppId:             appID,
				AppComponentSpecs: []v1beta1.AppComponentSpec{{ArtefactId: artID}},
			},
		},
	}

	zoneWithLimits := &v1beta1.AvailabilityZone{
		ObjectMeta: metav1.ObjectMeta{Name: "zone-roma", Namespace: ns},
		Spec: v1beta1.AvailabilityZoneSpec{
			RelationType:        string(v1beta1.FederationRelationHost),
			FederationContextId: fedCtxID,
			ZoneId:              zoneID,
		},
		Status: v1beta1.AvailabilityZoneStatus{
			State: v1beta1.ZoneStateAvailable,
			ComputeResourceQuotaLimits: []v1beta1.ComputeResourceInfo{
				{CpuArchType: "ISA_X86_64", NumCPU: "3", Memory: 4096},
			},
			FlavoursSupported: []v1beta1.FlavourSupported{
				{FlavourId: "medium", CpuArchType: "ISA_X86_64", NumCPU: 2, MemorySize: 2048, StorageSize: 20},
			},
		},
	}

	makeNewDeploy := func(name, instID, flavour string) *v1beta1.ApplicationDeployment {
		return &v1beta1.ApplicationDeployment{
			ObjectMeta: metav1.ObjectMeta{
				Name:       name,
				Namespace:  ns,
				Finalizers: []string{v1beta1.ApplicationDeploymentFinalizer},
			},
			Spec: v1beta1.ApplicationDeploymentSpec{
				RelationType:        string(v1beta1.FederationRelationHost),
				FederationContextId: fedCtxID,
				AppId:               appID,
				AppInstanceId:       instID,
				ZoneId:              zoneID,
				AppProviderId:       "provider_a",
				AppDetails: &v1beta1.AppDetails{
					AppVersion: "1.0.0",
					ZoneInfo: &v1beta1.ZoneInfo{
						FlavourId:           flavour,
						ResourceConsumption: quota.ResourceConsumptionAvoid,
					},
				},
			},
		}
	}

	t.Run("Admits compliant Host ApplicationDeployment into PENDING", func(t *testing.T) {
		sch := newScheme()
		dep := makeNewDeploy("dep-ok", "inst_ok_01", quota.FlavourNotSpecified)
		recorder := record.NewFakeRecorder(10)

		cl := fake.NewClientBuilder().
			WithScheme(sch).
			WithStatusSubresource(&v1beta1.ApplicationDeployment{}, &v1beta1.Federation{}, &v1beta1.AvailabilityZone{}).
			WithObjects(availableHostFed, zoneWithLimits, artefact, onboarding, dep).
			Build()

		r := &ApplicationDeploymentReconciler{
			Client:   cl,
			Scheme:   sch,
			Recorder: recorder,
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "dep-ok", Namespace: ns}})
		require.NoError(t, err)
		assert.Equal(t, ctrl.Result{}, res)

		var got v1beta1.ApplicationDeployment
		require.NoError(t, cl.Get(ctx, types.NamespacedName{Name: "dep-ok", Namespace: ns}, &got))
		assert.Equal(t, v1beta1.ApplicationDeploymentStatePending, got.Status.AppInstanceInfo.AppInstanceState)
		assert.NotEmpty(t, got.Status.AppInstanceInfo.AppInstIdentifier)
		assert.Empty(t, got.Annotations[quota.QuotaRejectionAnnotation])
	})

	t.Run("Rejects unsupported flavour with FAILED state, annotation, and Warning Event", func(t *testing.T) {
		sch := newScheme()
		dep := makeNewDeploy("dep-bad-flavour", "inst_bad_01", "huge-nonexistent")
		recorder := record.NewFakeRecorder(10)

		cl := fake.NewClientBuilder().
			WithScheme(sch).
			WithStatusSubresource(&v1beta1.ApplicationDeployment{}, &v1beta1.Federation{}, &v1beta1.AvailabilityZone{}).
			WithObjects(availableHostFed, zoneWithLimits, dep).
			Build()

		r := &ApplicationDeploymentReconciler{
			Client:   cl,
			Scheme:   sch,
			Recorder: recorder,
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "dep-bad-flavour", Namespace: ns}})
		require.NoError(t, err)
		assert.Equal(t, ctrl.Result{}, res)

		var got v1beta1.ApplicationDeployment
		require.NoError(t, cl.Get(ctx, types.NamespacedName{Name: "dep-bad-flavour", Namespace: ns}, &got))
		assert.Equal(t, v1beta1.ApplicationDeploymentStateFailed, got.Status.AppInstanceInfo.AppInstanceState)
		assert.Contains(t, got.Annotations[quota.QuotaRejectionAnnotation], quota.ReasonFlavourNotSupported)

		select {
		case ev := <-recorder.Events:
			assert.Contains(t, ev, "Warning "+quota.ReasonFlavourNotSupported)
		default:
			t.Fatal("expected Warning Kubernetes Event on flavour rejection")
		}
	})

	t.Run("Rejects deployment exceeding active zone CPU quota via Artefact fallback", func(t *testing.T) {
		sch := newScheme()
		existingReady := makeNewDeploy("dep-existing", "inst_ex_01", quota.FlavourNotSpecified)
		existingReady.Status.AppInstanceInfo.AppInstanceState = v1beta1.ApplicationDeploymentStateReady
		candidate := makeNewDeploy("dep-over", "inst_ov_02", quota.FlavourNotSpecified)
		recorder := record.NewFakeRecorder(10)

		cl := fake.NewClientBuilder().
			WithScheme(sch).
			WithStatusSubresource(&v1beta1.ApplicationDeployment{}, &v1beta1.Federation{}, &v1beta1.AvailabilityZone{}).
			WithObjects(availableHostFed, zoneWithLimits, artefact, onboarding, existingReady, candidate).
			Build()

		r := &ApplicationDeploymentReconciler{
			Client:   cl,
			Scheme:   sch,
			Recorder: recorder,
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "dep-over", Namespace: ns}})
		require.NoError(t, err)
		assert.Equal(t, ctrl.Result{}, res)

		var got v1beta1.ApplicationDeployment
		require.NoError(t, cl.Get(ctx, types.NamespacedName{Name: "dep-over", Namespace: ns}, &got))
		assert.Equal(t, v1beta1.ApplicationDeploymentStateFailed, got.Status.AppInstanceInfo.AppInstanceState)
		assert.Contains(t, got.Annotations[quota.QuotaRejectionAnnotation], quota.ReasonZoneQuotaExceeded)

		select {
		case ev := <-recorder.Events:
			assert.Contains(t, ev, "Warning "+quota.ReasonZoneQuotaExceeded)
		default:
			t.Fatal("expected Warning Kubernetes Event on quota rejection")
		}
	})

	t.Run("Backward compatible when AvailabilityZone omits quota limits and flavours", func(t *testing.T) {
		sch := newScheme()
		zoneMinimal := &v1beta1.AvailabilityZone{
			ObjectMeta: metav1.ObjectMeta{Name: "zone-min", Namespace: ns},
			Spec: v1beta1.AvailabilityZoneSpec{
				RelationType:        string(v1beta1.FederationRelationHost),
				FederationContextId: fedCtxID,
				ZoneId:              zoneID,
			},
			Status: v1beta1.AvailabilityZoneStatus{
				State: v1beta1.ZoneStateAvailable,
			},
		}
		dep := makeNewDeploy("dep-min", "inst_min_01", quota.FlavourNotSpecified)

		cl := fake.NewClientBuilder().
			WithScheme(sch).
			WithStatusSubresource(&v1beta1.ApplicationDeployment{}, &v1beta1.Federation{}, &v1beta1.AvailabilityZone{}).
			WithObjects(availableHostFed, zoneMinimal, dep).
			Build()

		r := &ApplicationDeploymentReconciler{
			Client: cl,
			Scheme: sch,
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "dep-min", Namespace: ns}})
		require.NoError(t, err)
		assert.Equal(t, ctrl.Result{}, res)

		var got v1beta1.ApplicationDeployment
		require.NoError(t, cl.Get(ctx, types.NamespacedName{Name: "dep-min", Namespace: ns}, &got))
		assert.Equal(t, v1beta1.ApplicationDeploymentStatePending, got.Status.AppInstanceInfo.AppInstanceState)
	})
}
