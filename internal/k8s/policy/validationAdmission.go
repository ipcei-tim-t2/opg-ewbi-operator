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
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/neonephos-katalis/opg-ewbi-operator/api/operator/v1beta1"
	"github.com/neonephos-katalis/opg-ewbi-operator/internal/opg"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicybindings,verbs=get;list;watch

const (
	// AllowedHostContextsAnnotation stores comma-separated HOST federationContextIds authorized within a Namespace.
	AllowedHostContextsAnnotation = "katalis.com/allowed-host-federation-contexts"

	// AllowedGuestContextsAnnotation stores comma-separated GUEST federationContextIds authorized within a Namespace.
	AllowedGuestContextsAnnotation = "katalis.com/allowed-guest-federation-contexts"

	// AllowedPartnerIDsAnnotation optionally restricts which origOPFederationId values are permitted in a Namespace.
	AllowedPartnerIDsAnnotation = "katalis.com/allowed-partner-ids"
)

// FederationReconciler manages namespace context annotations evaluated by static ValidatingAdmissionPolicies.
type FederationReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	opg.OPGClientsMapInterface
}

// AnnotationKeyForRole returns the Namespace annotation key used to authorize federationContextIds for the given role.
func AnnotationKeyForRole(role v1beta1.FederationRelation) (string, error) {
	switch role {
	case v1beta1.FederationRelationHost:
		return AllowedHostContextsAnnotation, nil
	case v1beta1.FederationRelationGuest:
		return AllowedGuestContextsAnnotation, nil
	default:
		return "", fmt.Errorf("unsupported federation relation role: %q", role)
	}
}

// FederationContextIdPolicy synchronizes the target Namespace's allowed federationContextIds annotation
// evaluated by the static Helm/Kustomize ValidatingAdmissionPolicy manifests.
func (r *FederationReconciler) FederationContextIdPolicy(
	ctx context.Context,
	namespace string,
	role v1beta1.FederationRelation,
	policyName string,
	action string,
	federationContextID string,
) error {
	log := ctrl.Log

	annKey, err := AnnotationKeyForRole(role)
	if err != nil {
		return err
	}

	if action != "add" && action != "remove" {
		return fmt.Errorf("invalid action: %s", action)
	}

	if federationContextID == "" {
		if action == "add" {
			return fmt.Errorf("federationContextId cannot be empty when adding policy context")
		}
		return nil
	}

	if namespace == "" {
		return fmt.Errorf("namespace cannot be empty when updating context policy")
	}

	if err := r.updateNamespaceContexts(ctx, namespace, annKey, action, federationContextID); err != nil {
		return err
	}

	log.Info(">>> [Federation][Policy] Synchronized namespace context annotation",
		"namespace", namespace,
		"role", role,
		"policyName", policyName,
		"action", action,
		"federationContextId", federationContextID,
	)
	return nil
}

func (r *FederationReconciler) updateNamespaceContexts(
	ctx context.Context,
	namespace string,
	annKey string,
	action string,
	federationContextID string,
) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ns corev1.Namespace
		if err := r.Client.Get(ctx, client.ObjectKey{Name: namespace}, &ns); err != nil {
			if apierrors.IsNotFound(err) && action == "remove" {
				return nil
			}
			return fmt.Errorf("failed to get namespace %q: %w", namespace, err)
		}

		origNs := ns.DeepCopy()
		if ns.Annotations == nil {
			ns.Annotations = make(map[string]string)
		}

		idSet := parseCommaList(ns.Annotations[annKey])
		_, alreadyPresent := idSet[federationContextID]

		if action == "add" {
			if alreadyPresent {
				return nil
			}
			idSet[federationContextID] = true
		} else {
			if !alreadyPresent {
				return nil
			}
			delete(idSet, federationContextID)
		}

		if len(idSet) == 0 {
			delete(ns.Annotations, annKey)
		} else {
			ns.Annotations[annKey] = formatSortedSet(idSet)
		}

		if err := r.Client.Patch(ctx, &ns, client.MergeFrom(origNs)); err != nil {
			if apierrors.IsNotFound(err) && action == "remove" {
				return nil
			}
			return err
		}
		return nil
	})
}

func parseCommaList(raw string) map[string]bool {
	res := make(map[string]bool)
	if strings.TrimSpace(raw) == "" {
		return res
	}
	for _, item := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			res[trimmed] = true
		}
	}
	return res
}

func formatSortedSet(set map[string]bool) string {
	items := make([]string, 0, len(set))
	for k := range set {
		items = append(items, k)
	}
	sort.Strings(items)
	return strings.Join(items, ",")
}
