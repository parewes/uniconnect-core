// Taken from mihomo (transport/sudoku, https://github.com/MetaCubeX/mihomo, GPL-3.0), which follows Sudoku
// (https://github.com/SUDOKU-ASCII/sudoku, GPL-3.0). Only the buffers and the names of the packages are different.

package table

const probOne = uint64(1) << 32

func pickPaddingThreshold(r *sudokuRand, pMin, pMax int) uint64 {
	if r == nil {
		return 0
	}
	if pMin < 0 {
		pMin = 0
	}
	if pMax < pMin {
		pMax = pMin
	}
	if pMax > 100 {
		pMax = 100
	}
	if pMin > 100 {
		pMin = 100
	}

	min := uint64(pMin) * probOne / 100
	max := uint64(pMax) * probOne / 100
	if max <= min {
		return min
	}
	u := uint64(r.Uint32())
	return min + (u * (max - min) >> 32)
}
