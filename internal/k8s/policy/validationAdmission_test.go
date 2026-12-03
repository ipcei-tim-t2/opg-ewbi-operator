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

package k8sPolicy

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/ext"
	"github.com/neonephos-katalis/opg-ewbi-operator/api/operator/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"
)

func TestFederationContextIdPolicy_NamespaceSync(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, admissionregistrationv1.AddToScheme(scheme))
	require.NoError(t, v1beta1.AddToScheme(scheme))

	nsA := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-partner-a"}}
	nsB := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-partner-b"}}

	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(nsA, nsB).
		Build()

	reconciler := &FederationReconciler{
		Client: c,
		Scheme: scheme,
	}

	ctx := context.Background()

	t.Run("Add isolates contexts per namespace without touching ValidatingAdmissionPolicies", func(t *testing.T) {
		require.NoError(t, reconciler.FederationContextIdPolicy(ctx, "ns-partner-a", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "add", "ctx-host-a"))
		require.NoError(t, reconciler.FederationContextIdPolicy(ctx, "ns-partner-b", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "add", "ctx-host-b"))

		var gotNsA, gotNsB corev1.Namespace
		require.NoError(t, c.Get(ctx, client.ObjectKey{Name: "ns-partner-a"}, &gotNsA))
		require.NoError(t, c.Get(ctx, client.ObjectKey{Name: "ns-partner-b"}, &gotNsB))

		assert.Equal(t, "ctx-host-a", gotNsA.Annotations[AllowedHostContextsAnnotation])
		assert.Equal(t, "ctx-host-b", gotNsB.Annotations[AllowedHostContextsAnnotation])

		var policies admissionregistrationv1.ValidatingAdmissionPolicyList
		require.NoError(t, c.List(ctx, &policies))
		assert.Empty(t, policies.Items, "controller should rely on static YAML policies rather than creating policies dynamically")
	})

	t.Run("Multiple contexts sorted cleanly and HOST/GUEST coexist", func(t *testing.T) {
		require.NoError(t, reconciler.FederationContextIdPolicy(ctx, "ns-partner-a", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "add", "ctx-host-a2"))
		require.NoError(t, reconciler.FederationContextIdPolicy(ctx, "ns-partner-a", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "add", "ctx-host-a2"))
		require.NoError(t, reconciler.FederationContextIdPolicy(ctx, "ns-partner-a", v1beta1.FederationRelationGuest, v1beta1.PolicyGuestName, "add", "ctx-guest-a"))

		var gotNsA corev1.Namespace
		require.NoError(t, c.Get(ctx, client.ObjectKey{Name: "ns-partner-a"}, &gotNsA))

		assert.Equal(t, "ctx-host-a,ctx-host-a2", gotNsA.Annotations[AllowedHostContextsAnnotation])
		assert.Equal(t, "ctx-guest-a", gotNsA.Annotations[AllowedGuestContextsAnnotation])
	})

	t.Run("Remove deletes only target context and cleans empty annotation", func(t *testing.T) {
		require.NoError(t, reconciler.FederationContextIdPolicy(ctx, "ns-partner-a", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "remove", "ctx-host-a"))

		var gotNsA corev1.Namespace
		require.NoError(t, c.Get(ctx, client.ObjectKey{Name: "ns-partner-a"}, &gotNsA))
		assert.Equal(t, "ctx-host-a2", gotNsA.Annotations[AllowedHostContextsAnnotation])

		require.NoError(t, reconciler.FederationContextIdPolicy(ctx, "ns-partner-a", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "remove", "ctx-host-a2"))
		require.NoError(t, c.Get(ctx, client.ObjectKey{Name: "ns-partner-a"}, &gotNsA))
		_, exists := gotNsA.Annotations[AllowedHostContextsAnnotation]
		assert.False(t, exists)
	})

	t.Run("Edge cases for empty ID, invalid action, and missing namespace", func(t *testing.T) {
		assert.Error(t, reconciler.FederationContextIdPolicy(ctx, "ns-partner-a", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "add", ""))
		assert.NoError(t, reconciler.FederationContextIdPolicy(ctx, "ns-partner-a", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "remove", ""))
		assert.NoError(t, reconciler.FederationContextIdPolicy(ctx, "non-existent-ns", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "remove", "ctx-any"))
		assert.Error(t, reconciler.FederationContextIdPolicy(ctx, "non-existent-ns", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "add", "ctx-any"))
		assert.Error(t, reconciler.FederationContextIdPolicy(ctx, "ns-partner-a", v1beta1.FederationRelationHost, v1beta1.PolicyHostName, "invalid", "ctx-any"))
	})
}

func loadStaticValidationPolicies(t *testing.T) map[string]admissionregistrationv1.ValidatingAdmissionPolicy {
	t.Helper()

	manifestPath := filepath.Join("..", "..", "..", "config", "rbac", "context_validation_policy.yaml")
	raw, err := os.ReadFile(manifestPath)
	require.NoError(t, err)

	policies := make(map[string]admissionregistrationv1.ValidatingAdmissionPolicy)
	decoder := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)

	for {
		var meta metav1.TypeMeta
		var docRaw runtime.RawExtension
		err := decoder.Decode(&docRaw)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if len(bytes.TrimSpace(docRaw.Raw)) == 0 {
			continue
		}
		require.NoError(t, yaml.Unmarshal(docRaw.Raw, &meta))
		if meta.Kind == "ValidatingAdmissionPolicy" {
			var p admissionregistrationv1.ValidatingAdmissionPolicy
			require.NoError(t, yaml.Unmarshal(docRaw.Raw, &p))
			policies[p.Name] = p
		}
	}

	return policies
}

func compileCELExpressions(t *testing.T, validations []admissionregistrationv1.Validation) []cel.Program {
	t.Helper()

	env, err := cel.NewEnv(
		cel.Variable("object", cel.DynType),
		cel.Variable("oldObject", cel.DynType),
		cel.Variable("namespaceObject", cel.DynType),
		cel.Variable("request", cel.DynType),
		ext.Strings(),
	)
	require.NoError(t, err)

	programs := make([]cel.Program, 0, len(validations))
	for _, v := range validations {
		ast, iss := env.Compile(v.Expression)
		require.NoError(t, iss.Err(), "CEL compilation failed for expression: %s", v.Expression)
		prg, err := env.Program(ast)
		require.NoError(t, err)
		programs = append(programs, prg)
	}
	return programs
}

func evaluatePolicy(t *testing.T, programs []cel.Program, resourceName string, object map[string]any, nsAnnotations map[string]string) bool {
	t.Helper()
	return evaluatePolicyOp(t, programs, "CREATE", resourceName, object, nil, nsAnnotations)
}

func evaluatePolicyOp(t *testing.T, programs []cel.Program, operation, resourceName string, object, oldObject map[string]any, nsAnnotations map[string]string) bool {
	t.Helper()

	nsMeta := map[string]any{}
	if nsAnnotations != nil {
		nsMeta["annotations"] = nsAnnotations
	}

	vars := map[string]any{
		"request": map[string]any{
			"operation": operation,
			"resource": map[string]any{
				"resource": resourceName,
			},
		},
		"object":    object,
		"oldObject": oldObject,
		"namespaceObject": map[string]any{
			"metadata": nsMeta,
		},
	}

	for _, prg := range programs {
		out, _, err := prg.Eval(vars)
		require.NoError(t, err)
		allowed, ok := out.Value().(bool)
		require.True(t, ok)
		if !allowed {
			return false
		}
	}
	return true
}

func TestStaticYAMLPolicies_CELEvaluation(t *testing.T) {
	policies := loadStaticValidationPolicies(t)

	hostPolicy, ok := policies[v1beta1.PolicyHostName]
	require.True(t, ok, "expected %s in context_validation_policy.yaml", v1beta1.PolicyHostName)
	guestPolicy, ok := policies[v1beta1.PolicyGuestName]
	require.True(t, ok, "expected %s in context_validation_policy.yaml", v1beta1.PolicyGuestName)

	hostPrograms := compileCELExpressions(t, hostPolicy.Spec.Validations)
	guestPrograms := compileCELExpressions(t, guestPolicy.Spec.Validations)

	t.Run("HOST policy allows matching federationContextId in partner namespace", func(t *testing.T) {
		obj := map[string]any{
			"spec": map[string]any{
				"relationType":        "HOST",
				"federationContextId": "ctx-host-a",
			},
		}
		nsAnn := map[string]string{
			AllowedHostContextsAnnotation: "ctx-host-a,ctx-host-a2",
		}
		assert.True(t, evaluatePolicy(t, hostPrograms, "applicationdeployments", obj, nsAnn))
		assert.True(t, evaluatePolicy(t, hostPrograms, "availabilityzones", obj, nsAnn))
		assert.True(t, evaluatePolicy(t, hostPrograms, "consumptionmonitorings", obj, nsAnn))
	})

	t.Run("HOST policy denies Confused Deputy using Partner B contextId inside Partner A namespace", func(t *testing.T) {
		obj := map[string]any{
			"spec": map[string]any{
				"relationType":        "HOST",
				"federationContextId": "ctx-host-b",
			},
		}
		nsAnn := map[string]string{
			AllowedHostContextsAnnotation: "ctx-host-a",
		}
		assert.False(t, evaluatePolicy(t, hostPrograms, "applicationdeployments", obj, nsAnn))
	})

	t.Run("HOST policy denies empty federationContextId even when annotation is empty", func(t *testing.T) {
		obj := map[string]any{
			"spec": map[string]any{
				"relationType":        "HOST",
				"federationContextId": "",
			},
		}
		nsAnn := map[string]string{
			AllowedHostContextsAnnotation: "",
		}
		assert.False(t, evaluatePolicy(t, hostPrograms, "images", obj, nsAnn))
		assert.False(t, evaluatePolicy(t, hostPrograms, "images", obj, nil))
	})

	t.Run("HOST policy allows GUEST resources to pass through while GUEST policy enforces GUEST context", func(t *testing.T) {
		guestObj := map[string]any{
			"spec": map[string]any{
				"relationType":        "GUEST",
				"federationContextId": "ctx-guest-a",
			},
		}
		assert.True(t, evaluatePolicy(t, hostPrograms, "artefacts", guestObj, nil))
		assert.True(t, evaluatePolicy(t, guestPrograms, "artefacts", guestObj, map[string]string{
			AllowedGuestContextsAnnotation: "ctx-guest-a",
		}))
		assert.False(t, evaluatePolicy(t, guestPrograms, "artefacts", guestObj, map[string]string{
			AllowedGuestContextsAnnotation: "ctx-guest-other",
		}))
	})

	t.Run("HOST Federation policy enforces allowed-partner-ids when configured and stays backward compatible when unset", func(t *testing.T) {
		fedPartnerA := map[string]any{
			"spec": map[string]any{
				"federationData": map[string]any{
					"relationType":       "HOST",
					"origOPFederationId": "partner-a",
				},
			},
		}
		fedImpersonator := map[string]any{
			"spec": map[string]any{
				"federationData": map[string]any{
					"relationType":       "HOST",
					"origOPFederationId": "partner-a",
				},
			},
		}

		// Backward compatible when annotation is omitted
		assert.True(t, evaluatePolicy(t, hostPrograms, "federations", fedPartnerA, nil))

		// Enforces partner-id when annotation is set on tenant namespace
		assert.True(t, evaluatePolicy(t, hostPrograms, "federations", fedPartnerA, map[string]string{
			AllowedPartnerIDsAnnotation: "partner-a",
		}))
		assert.False(t, evaluatePolicy(t, hostPrograms, "federations", fedImpersonator, map[string]string{
			AllowedPartnerIDsAnnotation: "partner-b",
		}))
	})

	t.Run("HOST policy blocks silent spec enlargement on UPDATE for ApplicationDeployment and Artefact while allowing metadata updates", func(t *testing.T) {
		nsAnn := map[string]string{
			AllowedHostContextsAnnotation: "ctx-host-a",
		}
		oldDeploy := map[string]any{
			"metadata": map[string]any{"name": "dep-1"},
			"spec": map[string]any{
				"relationType":        "HOST",
				"federationContextId": "ctx-host-a",
				"zoneId":              "zone-milano",
				"appDetails": map[string]any{
					"zoneInfo": map[string]any{"flavourId": "small"},
				},
			},
		}
		sameSpecMetadataUpdate := map[string]any{
			"metadata": map[string]any{
				"name":       "dep-1",
				"finalizers": []any{"katalis.com/applicationdeployment.opg.ewbi.finalizer"},
			},
			"spec": map[string]any{
				"relationType":        "HOST",
				"federationContextId": "ctx-host-a",
				"zoneId":              "zone-milano",
				"appDetails": map[string]any{
					"zoneInfo": map[string]any{"flavourId": "small"},
				},
			},
		}
		enlargedFlavourUpdate := map[string]any{
			"metadata": map[string]any{"name": "dep-1"},
			"spec": map[string]any{
				"relationType":        "HOST",
				"federationContextId": "ctx-host-a",
				"zoneId":              "zone-milano",
				"appDetails": map[string]any{
					"zoneInfo": map[string]any{"flavourId": "xlarge"},
				},
			},
		}
		roleSwitchUpdate := map[string]any{
			"metadata": map[string]any{"name": "dep-1"},
			"spec": map[string]any{
				"relationType":        "GUEST",
				"federationContextId": "ctx-host-a",
				"zoneId":              "zone-milano",
			},
		}

		assert.True(t, evaluatePolicyOp(t, hostPrograms, "UPDATE", "applicationdeployments", sameSpecMetadataUpdate, oldDeploy, nsAnn))
		assert.False(t, evaluatePolicyOp(t, hostPrograms, "UPDATE", "applicationdeployments", enlargedFlavourUpdate, oldDeploy, nsAnn))
		assert.False(t, evaluatePolicyOp(t, hostPrograms, "UPDATE", "applicationdeployments", roleSwitchUpdate, oldDeploy, nsAnn))

		oldArtefact := map[string]any{
			"spec": map[string]any{
				"relationType":        "HOST",
				"federationContextId": "ctx-host-a",
				"artefactId":          "art-1",
				"numOfInstances":      1,
			},
		}
		mutatedArtefact := map[string]any{
			"spec": map[string]any{
				"relationType":        "HOST",
				"federationContextId": "ctx-host-a",
				"artefactId":          "art-1",
				"numOfInstances":      16,
			},
		}
		assert.True(t, evaluatePolicyOp(t, hostPrograms, "UPDATE", "artefacts", oldArtefact, oldArtefact, nsAnn))
		assert.False(t, evaluatePolicyOp(t, hostPrograms, "UPDATE", "artefacts", mutatedArtefact, oldArtefact, nsAnn))
	})

	t.Run("HOST Federation policy keeps identity fields immutable on UPDATE while allowing network code updates", func(t *testing.T) {
		nsAnn := map[string]string{
			AllowedPartnerIDsAnnotation: "partner-a",
		}
		oldFed := map[string]any{
			"spec": map[string]any{
				"fixedNetworkIds": []any{"net-1"},
				"federationData": map[string]any{
					"relationType":       "HOST",
					"origOPFederationId": "partner-a",
					"origOPCountryCode":  "IT",
					"initialDate":        "2026-11-30T10:00:00Z",
				},
			},
		}
		validNetworkPatch := map[string]any{
			"spec": map[string]any{
				"fixedNetworkIds": []any{"net-1", "net-2"},
				"federationData": map[string]any{
					"relationType":       "HOST",
					"origOPFederationId": "partner-a",
					"origOPCountryCode":  "IT",
					"initialDate":        "2026-11-30T10:00:00Z",
				},
			},
		}
		mutatedDate := map[string]any{
			"spec": map[string]any{
				"fixedNetworkIds": []any{"net-1"},
				"federationData": map[string]any{
					"relationType":       "HOST",
					"origOPFederationId": "partner-a",
					"origOPCountryCode":  "IT",
					"initialDate":        "2026-12-01T10:00:00Z",
				},
			},
		}
		mutatedCountry := map[string]any{
			"spec": map[string]any{
				"fixedNetworkIds": []any{"net-1"},
				"federationData": map[string]any{
					"relationType":       "HOST",
					"origOPFederationId": "partner-a",
					"origOPCountryCode":  "FR",
					"initialDate":        "2026-11-30T10:00:00Z",
				},
			},
		}

		assert.True(t, evaluatePolicyOp(t, hostPrograms, "UPDATE", "federations", validNetworkPatch, oldFed, nsAnn))
		assert.False(t, evaluatePolicyOp(t, hostPrograms, "UPDATE", "federations", mutatedDate, oldFed, nsAnn))
		assert.False(t, evaluatePolicyOp(t, hostPrograms, "UPDATE", "federations", mutatedCountry, oldFed, nsAnn))
	})
}
