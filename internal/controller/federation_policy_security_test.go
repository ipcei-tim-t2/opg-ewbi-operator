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
	policy "github.com/neonephos-katalis/opg-ewbi-operator/internal/k8s/policy"
	"github.com/neonephos-katalis/opg-ewbi-operator/internal/quota"
	"github.com/neonephos-katalis/opg-ewbi-operator/pkg/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

func TestFederationReconciler_StaticPolicyAndAntiCollision(t *testing.T) {
	sch := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(sch))
	require.NoError(t, v1beta1.AddToScheme(sch))

	ctx := context.Background()

	t.Run("Host federation lifecycle synchronizes namespace annotation and cleans up on deletion", func(t *testing.T) {
		nsA := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-partner-a"}}
		initialTime := metav1.NewTime(time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC))
		fedA := &v1beta1.Federation{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "fed-partner-a",
				Namespace: "ns-partner-a",
			},
			Spec: v1beta1.FederationSpec{
				FederationData: &v1beta1.FederationData{
					RelationType:       string(v1beta1.FederationRelationHost),
					TechnologyType:     string(v1beta1.FederationTechnologyK8s),
					OrigOPFederationId: "partner-a",
					OrigOPCountryCode:  "IT",
					InitialDate:        initialTime,
					K8sOptions:         &v1beta1.K8sOptions{Namespace: "ns-partner-a"},
				},
			},
		}

		c := fake.NewClientBuilder().
			WithScheme(sch).
			WithObjects(nsA, fedA).
			WithStatusSubresource(&v1beta1.Federation{}).
			Build()

		r := &FederationReconciler{Client: c, Scheme: sch}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "fed-partner-a", Namespace: "ns-partner-a"}}

		// Reconcile 1: adds finalizer + policy=not-set
		_, err := r.Reconcile(ctx, req)
		require.NoError(t, err)

		// Reconcile 2: computes federationContextId and sets State=AVAILABLE
		_, err = r.Reconcile(ctx, req)
		require.NoError(t, err)

		// Reconcile 3: syncs contextId into Namespace annotation and sets policy=set
		_, err = r.Reconcile(ctx, req)
		require.NoError(t, err)

		var updatedFed v1beta1.Federation
		require.NoError(t, c.Get(ctx, req.NamespacedName, &updatedFed))
		expectedCtxID := uuid.CreateFederationContextId("partner-a", initialTime, "IT")
		assert.Equal(t, expectedCtxID, updatedFed.Status.FederationContextId)
		assert.Equal(t, v1beta1.FederationStateAvailable, updatedFed.Status.State)
		assert.Equal(t, "set", updatedFed.Annotations[v1beta1.FederationPolicyAnnotation])

		var updatedNs corev1.Namespace
		require.NoError(t, c.Get(ctx, client.ObjectKey{Name: "ns-partner-a"}, &updatedNs))
		assert.Equal(t, expectedCtxID, updatedNs.Annotations[policy.AllowedHostContextsAnnotation])

		// Delete Federation and verify namespace annotation is cleaned up
		require.NoError(t, c.Delete(ctx, &updatedFed))
		_, err = r.Reconcile(ctx, req)
		require.NoError(t, err)

		require.NoError(t, c.Get(ctx, client.ObjectKey{Name: "ns-partner-a"}, &updatedNs))
		_, exists := updatedNs.Annotations[policy.AllowedHostContextsAnnotation]
		assert.False(t, exists)

		err = c.Get(ctx, req.NamespacedName, &updatedFed)
		assert.True(t, apierrors.IsNotFound(err))
	})

	t.Run("Cross-namespace impersonation or context collision is rejected in cluster-wide mode", func(t *testing.T) {
		t.Setenv("CONTROLLER_CLUSTER_WIDE", "true")

		nsA := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: "ns-partner-a",
				Annotations: map[string]string{
					policy.AllowedHostContextsAnnotation: "ctx-legit-a",
				},
			},
		}
		nsB := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-partner-b"}}

		legitTime := metav1.NewTime(time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC))
		legitFed := &v1beta1.Federation{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "fed-partner-a",
				Namespace:  "ns-partner-a",
				Finalizers: []string{v1beta1.FederationFinalizer},
				Annotations: map[string]string{
					v1beta1.FederationPolicyAnnotation: "set",
				},
			},
			Spec: v1beta1.FederationSpec{
				FederationData: &v1beta1.FederationData{
					RelationType:       string(v1beta1.FederationRelationHost),
					TechnologyType:     string(v1beta1.FederationTechnologyK8s),
					OrigOPFederationId: "partner-a",
					OrigOPCountryCode:  "IT",
					InitialDate:        legitTime,
					K8sOptions:         &v1beta1.K8sOptions{Namespace: "ns-partner-a"},
				},
			},
			Status: v1beta1.FederationStatus{
				FederationContextId: uuid.CreateFederationContextId("partner-a", legitTime, "IT"),
				State:               v1beta1.FederationStateAvailable,
			},
		}

		// Attacker in ns-partner-b tries claiming origOPFederationId="partner-a" with a different date
		attackerFed := &v1beta1.Federation{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "fed-attacker",
				Namespace:  "ns-partner-b",
				Finalizers: []string{v1beta1.FederationFinalizer},
				Annotations: map[string]string{
					v1beta1.FederationPolicyAnnotation: "not-set",
				},
			},
			Spec: v1beta1.FederationSpec{
				FederationData: &v1beta1.FederationData{
					RelationType:       string(v1beta1.FederationRelationHost),
					TechnologyType:     string(v1beta1.FederationTechnologyK8s),
					OrigOPFederationId: "partner-a",
					OrigOPCountryCode:  "IT",
					InitialDate:        metav1.NewTime(legitTime.Add(5 * time.Minute)),
					K8sOptions:         &v1beta1.K8sOptions{Namespace: "ns-partner-b"},
				},
			},
		}

		c := fake.NewClientBuilder().
			WithScheme(sch).
			WithObjects(nsA, nsB, legitFed, attackerFed).
			WithStatusSubresource(&v1beta1.Federation{}).
			Build()

		r := &FederationReconciler{Client: c, Scheme: sch}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "fed-attacker", Namespace: "ns-partner-b"}}

		_, err := r.Reconcile(ctx, req)
		require.NoError(t, err)

		var gotAttacker v1beta1.Federation
		require.NoError(t, c.Get(ctx, req.NamespacedName, &gotAttacker))
		assert.Equal(t, v1beta1.FederationStateFailed, gotAttacker.Status.State)
		assert.Empty(t, gotAttacker.Status.FederationContextId)
		assert.Equal(t, "rejected", gotAttacker.Annotations[v1beta1.FederationPolicyAnnotation])

		var gotNsB corev1.Namespace
		require.NoError(t, c.Get(ctx, client.ObjectKey{Name: "ns-partner-b"}, &gotNsB))
		_, exists := gotNsB.Annotations[policy.AllowedHostContextsAnnotation]
		assert.False(t, exists, "rejected federation must not pollute partner-b namespace annotations")

		// Subsequent deletion of the rejected federation removes its finalizer cleanly
		require.NoError(t, c.Delete(ctx, &gotAttacker))
		_, err = r.Reconcile(ctx, req)
		require.NoError(t, err)
		err = c.Get(ctx, req.NamespacedName, &gotAttacker)
		assert.True(t, apierrors.IsNotFound(err))
	})

	t.Run("Failed collision attempt does not block a later legitimate partner federation", func(t *testing.T) {
		t.Setenv("CONTROLLER_CLUSTER_WIDE", "true")

		nsB := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-partner-b"}}
		failedAttempt := &v1beta1.Federation{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "fed-failed-old",
				Namespace:  "ns-old",
				Finalizers: []string{v1beta1.FederationFinalizer},
			},
			Spec: v1beta1.FederationSpec{
				FederationData: &v1beta1.FederationData{
					RelationType:       string(v1beta1.FederationRelationHost),
					TechnologyType:     string(v1beta1.FederationTechnologyK8s),
					OrigOPFederationId: "partner-b",
					OrigOPCountryCode:  "IT",
					InitialDate:        metav1.Now(),
					K8sOptions:         &v1beta1.K8sOptions{Namespace: "ns-old"},
				},
			},
			Status: v1beta1.FederationStatus{
				State: v1beta1.FederationStateFailed,
			},
		}

		legitPartnerB := &v1beta1.Federation{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "fed-partner-b",
				Namespace:  "ns-partner-b",
				Finalizers: []string{v1beta1.FederationFinalizer},
				Annotations: map[string]string{
					v1beta1.FederationPolicyAnnotation: "not-set",
				},
			},
			Spec: v1beta1.FederationSpec{
				FederationData: &v1beta1.FederationData{
					RelationType:       string(v1beta1.FederationRelationHost),
					TechnologyType:     string(v1beta1.FederationTechnologyK8s),
					OrigOPFederationId: "partner-b",
					OrigOPCountryCode:  "IT",
					InitialDate:        metav1.Now(),
					K8sOptions:         &v1beta1.K8sOptions{Namespace: "ns-partner-b"},
				},
			},
		}
		controllerutil.AddFinalizer(legitPartnerB, v1beta1.FederationFinalizer)

		c := fake.NewClientBuilder().
			WithScheme(sch).
			WithObjects(nsB, failedAttempt, legitPartnerB).
			WithStatusSubresource(&v1beta1.Federation{}).
			Build()

		r := &FederationReconciler{Client: c, Scheme: sch}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "fed-partner-b", Namespace: "ns-partner-b"}}

		_, err := r.Reconcile(ctx, req)
		require.NoError(t, err)

		var got v1beta1.Federation
		require.NoError(t, c.Get(ctx, req.NamespacedName, &got))
		assert.Equal(t, v1beta1.FederationStateAvailable, got.Status.State)
		assert.NotEmpty(t, got.Status.FederationContextId)
	})
}

func TestFederationAndZoneReconciler_PartnerNamespaceGovernance(t *testing.T) {
	sch := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(sch))
	require.NoError(t, v1beta1.AddToScheme(sch))
	ctx := context.Background()

	govCfg := &quota.GovernanceConfig{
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

	t.Run("Reconciles PSS and ResourceQuota from zones on dedicated namespace and cleans up on deletion", func(t *testing.T) {
		nsPartner := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "partner-gov"}}
		nsSystem := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "host-system"}}

		initialTime := metav1.NewTime(time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))
		fedPartner := &v1beta1.Federation{
			ObjectMeta: metav1.ObjectMeta{Name: "fed-gov", Namespace: "partner-gov"},
			Spec: v1beta1.FederationSpec{
				FederationData: &v1beta1.FederationData{
					RelationType:       string(v1beta1.FederationRelationHost),
					TechnologyType:     string(v1beta1.FederationTechnologyK8s),
					OrigOPFederationId: "partner-gov-op",
					OrigOPCountryCode:  "IT",
					InitialDate:        initialTime,
					K8sOptions:         &v1beta1.K8sOptions{Namespace: "partner-gov"},
				},
			},
		}
		fedSystem := &v1beta1.Federation{
			ObjectMeta: metav1.ObjectMeta{Name: "fed-sys", Namespace: "host-system"},
			Spec: v1beta1.FederationSpec{
				FederationData: &v1beta1.FederationData{
					RelationType:       string(v1beta1.FederationRelationHost),
					TechnologyType:     string(v1beta1.FederationTechnologyK8s),
					OrigOPFederationId: "partner-sys-op",
					OrigOPCountryCode:  "IT",
					InitialDate:        initialTime,
					K8sOptions:         &v1beta1.K8sOptions{Namespace: "host-system"},
				},
			},
		}

		c := fake.NewClientBuilder().
			WithScheme(sch).
			WithObjects(nsPartner, nsSystem, fedPartner, fedSystem).
			WithStatusSubresource(&v1beta1.Federation{}, &v1beta1.AvailabilityZone{}).
			Build()

		fedRec := &FederationReconciler{Client: c, Scheme: sch, GovernanceConfig: govCfg}
		zoneRec := &ZoneReconciler{Client: c, Scheme: sch, GovernanceConfig: govCfg}

		// Reconcile system namespace federation -> never creates ResourceQuota or PSS labels.
		sysReq := ctrl.Request{NamespacedName: types.NamespacedName{Name: "fed-sys", Namespace: "host-system"}}
		_, err := fedRec.Reconcile(ctx, sysReq)
		require.NoError(t, err)
		_, err = fedRec.Reconcile(ctx, sysReq)
		require.NoError(t, err)
		_, err = fedRec.Reconcile(ctx, sysReq)
		require.NoError(t, err)

		var sysRQ corev1.ResourceQuota
		err = c.Get(ctx, types.NamespacedName{Namespace: "host-system", Name: quota.PartnerResourceQuotaName}, &sysRQ)
		assert.True(t, apierrors.IsNotFound(err))

		// Reconcile dedicated partner namespace federation -> creates default ResourceQuota + PSS.
		pReq := ctrl.Request{NamespacedName: types.NamespacedName{Name: "fed-gov", Namespace: "partner-gov"}}
		for range 3 {
			_, err = fedRec.Reconcile(ctx, pReq)
			require.NoError(t, err)
		}

		var gotFed v1beta1.Federation
		require.NoError(t, c.Get(ctx, pReq.NamespacedName, &gotFed))
		require.Equal(t, v1beta1.FederationStateAvailable, gotFed.Status.State)
		require.NotEmpty(t, gotFed.Status.FederationContextId)

		var partnerNS corev1.Namespace
		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: "partner-gov"}, &partnerNS))
		assert.Equal(t, "baseline", partnerNS.Labels["pod-security.kubernetes.io/enforce"])
		assert.Equal(t, "restricted", partnerNS.Labels["pod-security.kubernetes.io/warn"])
		assert.Equal(t, "true", partnerNS.Labels[quota.PSSManagedLabel])

		var partnerRQ corev1.ResourceQuota
		require.NoError(t, c.Get(ctx, types.NamespacedName{Namespace: "partner-gov", Name: quota.PartnerResourceQuotaName}, &partnerRQ))
		defaultCPU := partnerRQ.Spec.Hard[corev1.ResourceLimitsCPU]
		assert.Zero(t, defaultCPU.Cmp(resource.MustParse("4")))

		// Reconcile Host AvailabilityZone with 6 CPU / 12288 MiB limits -> ZoneReconciler updates ResourceQuota.
		az := &v1beta1.AvailabilityZone{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "zone-edge-1",
				Namespace:  "partner-gov",
				Finalizers: []string{v1beta1.AvailabilityZoneFinalizer},
			},
			Spec: v1beta1.AvailabilityZoneSpec{
				RelationType:        string(v1beta1.FederationRelationHost),
				FederationContextId: gotFed.Status.FederationContextId,
				ZoneId:              "edge-1",
			},
			Status: v1beta1.AvailabilityZoneStatus{
				State: v1beta1.ZoneStateAvailable,
				ComputeResourceQuotaLimits: []v1beta1.ComputeResourceInfo{
					{CpuArchType: "ISA_X86_64", NumCPU: "6", Memory: 12288},
				},
			},
		}
		require.NoError(t, c.Create(ctx, az))
		_, err = zoneRec.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "zone-edge-1", Namespace: "partner-gov"}})
		require.NoError(t, err)

		require.NoError(t, c.Get(ctx, types.NamespacedName{Namespace: "partner-gov", Name: quota.PartnerResourceQuotaName}, &partnerRQ))
		zoneCPU := partnerRQ.Spec.Hard[corev1.ResourceLimitsCPU]
		zoneMem := partnerRQ.Spec.Hard[corev1.ResourceLimitsMemory]
		assert.Zero(t, zoneCPU.Cmp(resource.MustParse("6")))
		assert.Zero(t, zoneMem.Cmp(resource.MustParse("12288Mi")))

		// Delete partner Federation -> ResourceQuota and managed PSS labels are cleaned up.
		require.NoError(t, c.Delete(ctx, &gotFed))
		_, err = fedRec.Reconcile(ctx, pReq)
		require.NoError(t, err)

		err = c.Get(ctx, types.NamespacedName{Namespace: "partner-gov", Name: quota.PartnerResourceQuotaName}, &partnerRQ)
		assert.True(t, apierrors.IsNotFound(err))

		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: "partner-gov"}, &partnerNS))
		assert.Empty(t, partnerNS.Labels["pod-security.kubernetes.io/enforce"])
		assert.Empty(t, partnerNS.Labels[quota.PSSManagedLabel])
	})
}
