#pragma once
#include "rust/cxx.h"
#include <cstdint>

namespace lattice_ffi {
rust::String reduce_flatter(rust::Str matrix, double rhf);
rust::String reduce_lll(rust::Str matrix, double delta, double eta);
rust::String reduce_bkz(rust::Str matrix, uint32_t block_size, uint32_t max_loops,
                        uint32_t precision);

}
