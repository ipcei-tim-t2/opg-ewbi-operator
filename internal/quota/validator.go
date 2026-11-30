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
	"math"
	"strings"

	"github.com/neonephos-katalis/opg-ewbi-operator/api/operator/v1beta1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// FlavourNotSpecified is the GSMA sentinel indicating compute requirements are derived from the application's Artefacts.
	FlavourNotSpecified = "NOT_SPECIFIED"

	// QuotaRejectionAnnotation stores a human-readable reason on ApplicationDeployment metadata when rejected by quota/flavour checks.
	QuotaRejectionAnnotation = "katalis.com/quota-rejection-reason"

	ReasonFlavourNotSupported = "FlavourNotSupported"
	ReasonMissingResourceSpec = "MissingResourceProfile"
	ReasonZoneQuotaExceeded   = "ZoneQuotaExceeded"
	ReasonIncompatibleArch    = "IncompatibleCPUArch"
	ResourceConsumptionShall  = "RESERVED_RES_SHALL"
	ResourceConsumptionPrefer = "RESERVED_RES_PREFER"
	ResourceConsumptionAvoid  = "RESERVED_RES_AVOID"
	ResourceConsumptionForbid = "RESERVED_RES_FORBID"
	bytesPerGiB               = int64(1024 * 1024 * 1024)
)

// ViolationError represents a non-transient domain failure during flavour or quota admission checks.
type ViolationError struct {
	Reason  string
	Message string
}

func (e *ViolationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Reason, e.Message)
}

// ComputeDemand captures the normalized compute requirements for one ApplicationDeployment.
type ComputeDemand struct {
	CPUMillis   int64
	MemoryMiB   int64
	StorageGiB  int64
	GPUs        int64
	VPUs        int64
	FPGAs       int64
	CPUArchType string
	Resolved    bool
}

// PoolBudget captures aggregated limits from a zone's ComputeResourceInfo entries.
type PoolBudget struct {
	CPUMillis  int64
	MemoryMiB  int64
	StorageGiB int64
	GPUs       int64
	NvidiaGPUs int64
	AMDGPUs    int64
	VPUs       int64
	FPGAs      int64

	HasEntries   bool
	HasCPU       bool
	HasMemory    bool
	HasStorage   bool
	HasGPU       bool
	HasVPU       bool
	HasFPGA      bool
	ArchMismatch bool
}

// ValidateApplicationDeployment enforces AvailabilityZone flavour compatibility and active compute quota
// limits for a new Host ApplicationDeployment.
//
// Backward compatibility: if no Host AvailabilityZone is registered for (federationContextId, zoneId),
// or the zone omits FlavoursSupported, ReservedComputeResources, and ComputeResourceQuotaLimits,
// validation succeeds without error.
func ValidateApplicationDeployment(ctx context.Context, c client.Client, appDeploy *v1beta1.ApplicationDeployment) error {
	if appDeploy == nil || isGuestRelation(appDeploy.Spec.RelationType) {
		return nil
	}

	zone, err := findHostAvailabilityZone(ctx, c, appDeploy.Namespace, appDeploy.Spec.FederationContextId, appDeploy.Spec.ZoneId)
	if err != nil {
		return err
	}
	if zone == nil {
		return nil
	}

	hasFlavourList := len(zone.Status.FlavoursSupported) > 0
	hasQuotaLimits := len(zone.Status.ComputeResourceQuotaLimits) > 0 || len(zone.Status.ReservedComputeResources) > 0
	if !hasFlavourList && !hasQuotaLimits {
		return nil
	}

	cache := &demandLookupCache{
		client:       c,
		namespace:    appDeploy.Namespace,
		fedContextID: appDeploy.Spec.FederationContextId,
	}

	// Step 1: Resolve compute demand (flavour match or ApplicationOnboarding -> Artefact fallback).
	reqDemand, err := resolveDeploymentDemand(ctx, cache, zone, appDeploy, hasQuotaLimits)
	if err != nil {
		return err
	}

	// Step 2: If only FlavoursSupported was configured (without quantitative quota descriptors), flavour validation suffices.
	if !hasQuotaLimits {
		return nil
	}

	// Step 3: Aggregate zone budgets (ReservedComputeResources and ComputeResourceQuotaLimits) scoped to CPU arch if applicable.
	reservedBudget, err := aggregatePoolBudget(zone.Status.ReservedComputeResources, reqDemand.CPUArchType)
	if err != nil {
		return fmt.Errorf("invalid reservedComputeResources on zone %q: %w", zone.Spec.ZoneId, err)
	}
	nonReservedBudget, err := aggregatePoolBudget(zone.Status.ComputeResourceQuotaLimits, reqDemand.CPUArchType)
	if err != nil {
		return fmt.Errorf("invalid computeResourceQuotaLimits on zone %q: %w", zone.Spec.ZoneId, err)
	}

	// Reject explicit CPU architecture mismatches when the zone declares architecture-specific pools.
	if reqDemand.CPUArchType != "" && !reservedBudget.HasEntries && !nonReservedBudget.HasEntries &&
		(reservedBudget.ArchMismatch || nonReservedBudget.ArchMismatch) {
		return &ViolationError{
			Reason:  ReasonIncompatibleArch,
			Message: fmt.Sprintf("requested CPU architecture %q is not supported by zone %q", reqDemand.CPUArchType, appDeploy.Spec.ZoneId),
		}
	}

	// Step 4: Collect active Host ApplicationDeployments on the same (federationContextId, zoneId).
	var deployList v1beta1.ApplicationDeploymentList
	if err := c.List(ctx, &deployList, client.InNamespace(appDeploy.Namespace)); err != nil {
		return err
	}

	activeAllocations := make([]allocatedItem, 0, len(deployList.Items)+1)
	for i := range deployList.Items {
		existing := &deployList.Items[i]
		if existing.Namespace == appDeploy.Namespace && existing.Name == appDeploy.Name {
			continue
		}
		if !existing.GetDeletionTimestamp().IsZero() || isGuestRelation(existing.Spec.RelationType) {
			continue
		}
		if existing.Spec.FederationContextId != appDeploy.Spec.FederationContextId || existing.Spec.ZoneId != appDeploy.Spec.ZoneId {
			continue
		}
		state := existing.Status.AppInstanceInfo.AppInstanceState
		if state != v1beta1.ApplicationDeploymentStatePending && state != v1beta1.ApplicationDeploymentStateReady {
			continue
		}

		// When quota is arch-specific, only count existing deployments targeting the same arch (or unspecified arch).
		existingDemand, resErr := resolveDeploymentDemand(ctx, cache, zone, existing, false)
		if resErr != nil {
			// Skip unresolvable historical items if they are malformed/invalid flavour rather than blocking unrelated lookups.
			if _, ok := resErr.(*ViolationError); ok {
				continue
			}
			return resErr
		}
		if reqDemand.CPUArchType != "" && existingDemand.CPUArchType != "" && !archCompatible(existingDemand.CPUArchType, reqDemand.CPUArchType) {
			continue
		}
		activeAllocations = append(activeAllocations, allocatedItem{
			consumption: normalizeConsumption(existing),
			demand:      existingDemand,
		})
	}

	return checkCapacityFit(appDeploy.Spec.ZoneId, reservedBudget, nonReservedBudget, activeAllocations, allocatedItem{
		consumption: normalizeConsumption(appDeploy),
		demand:      reqDemand,
	})
}

// AggregateZoneStatusTotal computes the total allowed resources on a single AvailabilityZone
// (ReservedComputeResources + ComputeResourceQuotaLimits).
func AggregateZoneStatusTotal(zone *v1beta1.AvailabilityZone) (PoolBudget, error) {
	if zone == nil {
		return PoolBudget{}, nil
	}
	entries := make([]v1beta1.ComputeResourceInfo, 0, len(zone.Status.ReservedComputeResources)+len(zone.Status.ComputeResourceQuotaLimits))
	entries = append(entries, zone.Status.ReservedComputeResources...)
	entries = append(entries, zone.Status.ComputeResourceQuotaLimits...)
	return aggregatePoolBudget(entries, "")
}

type allocatedItem struct {
	consumption string
	demand      ComputeDemand
}

// demandLookupCache lazy-loads and caches Host ApplicationOnboarding and Artefact resources once per validation call.
type demandLookupCache struct {
	client       client.Client
	namespace    string
	fedContextID string
	loaded       bool
	onboards     map[string]*v1beta1.ApplicationOnboarding
	artefacts    map[string]*v1beta1.Artefact
}

func (c *demandLookupCache) ensureLoaded(ctx context.Context) error {
	if c.loaded {
		return nil
	}
	var onboardList v1beta1.ApplicationOnboardingList
	if err := c.client.List(ctx, &onboardList, client.InNamespace(c.namespace)); err != nil {
		return err
	}
	c.onboards = make(map[string]*v1beta1.ApplicationOnboarding, len(onboardList.Items))
	for i := range onboardList.Items {
		o := &onboardList.Items[i]
		if isGuestRelation(o.Spec.RelationType) || o.Spec.FederationContextId != c.fedContextID || o.Spec.AppInfo == nil || o.Spec.AppInfo.AppId == "" {
			continue
		}
		c.onboards[o.Spec.AppInfo.AppId] = o
	}

	var artList v1beta1.ArtefactList
	if err := c.client.List(ctx, &artList, client.InNamespace(c.namespace)); err != nil {
		return err
	}
	c.artefacts = make(map[string]*v1beta1.Artefact, len(artList.Items))
	for i := range artList.Items {
		art := &artList.Items[i]
		if isGuestRelation(art.Spec.RelationType) || art.Spec.FederationContextId != c.fedContextID || art.Spec.ArtefactId == "" {
			continue
		}
		c.artefacts[art.Spec.ArtefactId] = art
	}
	c.loaded = true
	return nil
}

func resolveDeploymentDemand(
	ctx context.Context,
	cache *demandLookupCache,
	zone *v1beta1.AvailabilityZone,
	appDeploy *v1beta1.ApplicationDeployment,
	strictProfileRequired bool,
) (ComputeDemand, error) {
	var demand ComputeDemand
	var flavourID string
	if appDeploy.Spec.AppDetails != nil && appDeploy.Spec.AppDetails.ZoneInfo != nil {
		flavourID = strings.TrimSpace(appDeploy.Spec.AppDetails.ZoneInfo.FlavourId)
	}

	if flavourID != "" && flavourID != FlavourNotSpecified && len(zone.Status.FlavoursSupported) > 0 {
		for i := range zone.Status.FlavoursSupported {
			f := &zone.Status.FlavoursSupported[i]
			if f.FlavourId != flavourID {
				continue
			}
			var gpus int64
			for _, g := range f.Gpu {
				if g.NumGPU > 0 {
					gpus += int64(g.NumGPU)
				}
			}
			return ComputeDemand{
				CPUMillis:   int64(f.NumCPU) * 1000,
				MemoryMiB:   int64(f.MemorySize),
				StorageGiB:  int64(f.StorageSize),
				GPUs:        gpus,
				VPUs:        int64(f.Vpu),
				FPGAs:       int64(f.Fpga),
				CPUArchType: normalizeArchType(f.CpuArchType),
				Resolved:    true,
			}, nil
		}
		return demand, &ViolationError{
			Reason:  ReasonFlavourNotSupported,
			Message: fmt.Sprintf("flavourId %q is not supported by availability zone %q", flavourID, appDeploy.Spec.ZoneId),
		}
	}

	// Fallback: resolve compute profile from ApplicationOnboarding -> Artefact components.
	if err := cache.ensureLoaded(ctx); err != nil {
		return demand, err
	}
	onboard := cache.onboards[appDeploy.Spec.AppId]
	if onboard != nil && onboard.Spec.AppInfo != nil {
		for _, appComp := range onboard.Spec.AppInfo.AppComponentSpecs {
			art := cache.artefacts[appComp.ArtefactId]
			if art == nil || art.Spec.ArtefactBody == nil {
				continue
			}
			for _, comp := range art.Spec.ArtefactBody.ComponentSpec {
				instances := int64(comp.NumOfInstances)
				if instances <= 0 && comp.ComputeResourceProfile != nil &&
					(strings.TrimSpace(comp.ComputeResourceProfile.NumCPU) != "" || comp.ComputeResourceProfile.Memory > 0) {
					instances = 1
				}
				if instances <= 0 {
					continue
				}
				if comp.ComputeResourceProfile != nil {
					if cpuStr := strings.TrimSpace(comp.ComputeResourceProfile.NumCPU); cpuStr != "" {
						q, qErr := resource.ParseQuantity(cpuStr)
						if qErr != nil {
							return demand, &ViolationError{
								Reason:  ReasonMissingResourceSpec,
								Message: fmt.Sprintf("invalid artefact computeResourceProfile.numCPU %q for artefact %q: %v", cpuStr, art.Spec.ArtefactId, qErr),
							}
						}
						demand.CPUMillis += q.MilliValue() * instances
						demand.Resolved = true
					}
					if comp.ComputeResourceProfile.Memory > 0 {
						demand.MemoryMiB += comp.ComputeResourceProfile.Memory * instances
						demand.Resolved = true
					}
					if arch := normalizeArchType(comp.ComputeResourceProfile.CPUArchType); arch != "" && demand.CPUArchType == "" {
						demand.CPUArchType = arch
					}
				}
				for _, pv := range comp.PersistentVolumes {
					if gib := parseStorageGiB(pv.VolumeSize); gib > 0 {
						demand.StorageGiB += gib * instances
					}
				}
			}
		}
	}

	if strictProfileRequired && !demand.Resolved {
		return demand, &ViolationError{
			Reason:  ReasonMissingResourceSpec,
			Message: fmt.Sprintf("zone %q enforces compute quotas but neither a supported flavourId nor ApplicationOnboarding/Artefact computeResourceProfile was found for appId %q", appDeploy.Spec.ZoneId, appDeploy.Spec.AppId),
		}
	}
	return demand, nil
}

func checkCapacityFit(
	zoneID string,
	reserved PoolBudget,
	nonReserved PoolBudget,
	existing []allocatedItem,
	candidate allocatedItem,
) error {
	enforceCPU := reserved.HasCPU || nonReserved.HasCPU
	enforceMem := reserved.HasMemory || nonReserved.HasMemory ||
		((reserved.HasEntries || nonReserved.HasEntries) && enforceCPU && reserved.CPUMillis+nonReserved.CPUMillis == 0 && reserved.MemoryMiB+nonReserved.MemoryMiB == 0)

	allItems := make([]allocatedItem, 0, len(existing)+1)
	allItems = append(allItems, existing...)
	allItems = append(allItems, candidate)

	dims := []struct {
		name    string
		enabled bool
		res     int64
		nonRes  int64
		extract func(ComputeDemand) int64
	}{
		{"CPU (millicores)", enforceCPU, reserved.CPUMillis, nonReserved.CPUMillis, func(d ComputeDemand) int64 { return d.CPUMillis }},
		{"Memory (MiB)", enforceMem, reserved.MemoryMiB, nonReserved.MemoryMiB, func(d ComputeDemand) int64 { return d.MemoryMiB }},
		{"Storage (GiB)", reserved.HasStorage || nonReserved.HasStorage, reserved.StorageGiB, nonReserved.StorageGiB, func(d ComputeDemand) int64 { return d.StorageGiB }},
		{"GPU", reserved.HasGPU || nonReserved.HasGPU || candidate.demand.GPUs > 0, reserved.GPUs, nonReserved.GPUs, func(d ComputeDemand) int64 { return d.GPUs }},
		{"VPU", reserved.HasVPU || nonReserved.HasVPU || candidate.demand.VPUs > 0, reserved.VPUs, nonReserved.VPUs, func(d ComputeDemand) int64 { return d.VPUs }},
		{"FPGA", reserved.HasFPGA || nonReserved.HasFPGA || candidate.demand.FPGAs > 0, reserved.FPGAs, nonReserved.FPGAs, func(d ComputeDemand) int64 { return d.FPGAs }},
	}

	for _, d := range dims {
		if !d.enabled {
			continue
		}
		if err := simulateDualPoolFit(zoneID, d.name, d.res, d.nonRes, allItems, d.extract); err != nil {
			return err
		}
	}
	return nil
}

// simulateDualPoolFit verifies whether active allocations plus the candidate deployment fit within
// ReservedComputeResources (R) and ComputeResourceQuotaLimits (Q) under GSMA ResourceConsumption semantics:
// RESERVED_RES_SHALL (R only), RESERVED_RES_FORBID (Q only), RESERVED_RES_PREFER (R -> Q), RESERVED_RES_AVOID (Q -> R).
func simulateDualPoolFit(
	zoneID, dimName string,
	resLimit, nonResLimit int64,
	items []allocatedItem,
	extract func(ComputeDemand) int64,
) error {
	var shallTotal, forbidTotal, preferTotal, avoidTotal int64
	candidateMode := items[len(items)-1].consumption
	if extract(items[len(items)-1].demand) <= 0 {
		return nil
	}

	for _, it := range items {
		val := extract(it.demand)
		if val <= 0 {
			continue
		}
		switch it.consumption {
		case ResourceConsumptionShall:
			shallTotal += val
		case ResourceConsumptionForbid:
			forbidTotal += val
		case ResourceConsumptionPrefer:
			preferTotal += val
		default:
			avoidTotal += val
		}
	}

	if shallTotal > resLimit {
		return &ViolationError{
			Reason: ReasonZoneQuotaExceeded,
			Message: fmt.Sprintf("zone %q reserved %s quota exceeded under %s: required total=%d, reserved limit=%d",
				zoneID, dimName, candidateMode, shallTotal, resLimit),
		}
	}
	if forbidTotal > nonResLimit {
		return &ViolationError{
			Reason: ReasonZoneQuotaExceeded,
			Message: fmt.Sprintf("zone %q non-reserved %s quota exceeded under %s: required total=%d, quota limit=%d",
				zoneID, dimName, candidateMode, forbidTotal, nonResLimit),
		}
	}

	resRemaining := resLimit - shallTotal
	nonResRemaining := nonResLimit - forbidTotal
	totalRequired := shallTotal + forbidTotal + preferTotal + avoidTotal

	if preferTotal <= resRemaining {
		resRemaining -= preferTotal
	} else {
		spill := preferTotal - resRemaining
		resRemaining = 0
		if spill > nonResRemaining {
			return &ViolationError{
				Reason: ReasonZoneQuotaExceeded,
				Message: fmt.Sprintf("zone %q total %s quota exceeded under %s: combined capacity=%d (reserved=%d, nonReserved=%d), active+requested=%d",
					zoneID, dimName, candidateMode, resLimit+nonResLimit, resLimit, nonResLimit, totalRequired),
			}
		}
		nonResRemaining -= spill
	}

	if avoidTotal > resRemaining+nonResRemaining {
		return &ViolationError{
			Reason: ReasonZoneQuotaExceeded,
			Message: fmt.Sprintf("zone %q total %s quota exceeded under %s: combined capacity=%d (reserved=%d, nonReserved=%d), active+requested=%d",
				zoneID, dimName, candidateMode, resLimit+nonResLimit, resLimit, nonResLimit, totalRequired),
		}
	}
	return nil
}

func aggregatePoolBudget(entries []v1beta1.ComputeResourceInfo, targetArch string) (PoolBudget, error) {
	var budget PoolBudget
	if len(entries) == 0 {
		return budget, nil
	}

	selected := entries
	if targetArch != "" {
		hasArchTags := false
		var matched []v1beta1.ComputeResourceInfo
		for _, e := range entries {
			if e.CpuArchType != "" {
				hasArchTags = true
			}
			if archCompatible(e.CpuArchType, targetArch) {
				matched = append(matched, e)
			}
		}
		if hasArchTags {
			if len(matched) == 0 {
				budget.ArchMismatch = true
				return budget, nil
			}
			selected = matched
		}
	}

	budget.HasEntries = len(selected) > 0
	for _, entry := range selected {
		if cpuStr := strings.TrimSpace(entry.NumCPU); cpuStr != "" {
			q, err := resource.ParseQuantity(cpuStr)
			if err != nil {
				return budget, err
			}
			budget.CPUMillis += q.MilliValue()
			budget.HasCPU = true
		}
		if entry.Memory > 0 {
			budget.MemoryMiB += entry.Memory
			budget.HasMemory = true
		}
		if entry.DiskStorage > 0 {
			budget.StorageGiB += int64(entry.DiskStorage)
			budget.HasStorage = true
		}
		for _, g := range entry.Gpu {
			if g.NumGPU <= 0 {
				continue
			}
			budget.GPUs += int64(g.NumGPU)
			budget.HasGPU = true
			if g.GpuVendorType == "GPU_PROVIDER_AMD" {
				budget.AMDGPUs += int64(g.NumGPU)
			} else {
				budget.NvidiaGPUs += int64(g.NumGPU)
			}
		}
		if entry.Vpu > 0 {
			budget.VPUs += int64(entry.Vpu)
			budget.HasVPU = true
		}
		if entry.Fpga > 0 {
			budget.FPGAs += int64(entry.Fpga)
			budget.HasFPGA = true
		}
	}
	return budget, nil
}

func findHostAvailabilityZone(
	ctx context.Context,
	c client.Client,
	namespace, fedContextID, zoneID string,
) (*v1beta1.AvailabilityZone, error) {
	if zoneID == "" {
		return nil, nil
	}
	var zoneList v1beta1.AvailabilityZoneList
	if err := c.List(ctx, &zoneList, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	for i := range zoneList.Items {
		z := &zoneList.Items[i]
		if !isGuestRelation(z.Spec.RelationType) && z.Spec.FederationContextId == fedContextID && z.Spec.ZoneId == zoneID {
			return z, nil
		}
	}
	return nil, nil
}

func isGuestRelation(relation string) bool {
	return relation == string(v1beta1.FederationRelationGuest)
}

func normalizeConsumption(appDeploy *v1beta1.ApplicationDeployment) string {
	if appDeploy.Spec.AppDetails == nil || appDeploy.Spec.AppDetails.ZoneInfo == nil || appDeploy.Spec.AppDetails.ZoneInfo.ResourceConsumption == "" {
		return ResourceConsumptionAvoid
	}
	return appDeploy.Spec.AppDetails.ZoneInfo.ResourceConsumption
}

func normalizeArchType(arch string) string {
	switch strings.TrimSpace(arch) {
	case "ISA_X86", "ISA_X86_64":
		return "ISA_X86_64"
	case "ISA_ARM_64":
		return "ISA_ARM_64"
	default:
		return strings.TrimSpace(arch)
	}
}

func archCompatible(poolArch, targetArch string) bool {
	if poolArch == "" || targetArch == "" {
		return true
	}
	return normalizeArchType(poolArch) == normalizeArchType(targetArch)
}

func parseStorageGiB(raw string) int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	q, err := resource.ParseQuantity(raw)
	if err != nil {
		return 0
	}
	bytes := q.Value()
	if bytes <= 0 {
		return 0
	}
	return int64(math.Ceil(float64(bytes) / float64(bytesPerGiB)))
}
