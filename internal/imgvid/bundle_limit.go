package imgvid

// ReasonMaterialTooLarge refuses an order whose material is above the entry's registered limit.
const ReasonMaterialTooLarge = "material_too_large"

// AboveBundleLimit reports whether files of these sizes are together above the entry's
// max_stage_bundle_bytes. Only image entries register one.
func (e Entry) AboveBundleLimit(taskType TaskType, sizes ...int) bool {
	var sum uint64
	for _, n := range sizes {
		sum += uint64(n)
	}
	return taskType == ImageGeneration && e.MaxStageBundleBytes != 0 && sum > e.MaxStageBundleBytes
}
