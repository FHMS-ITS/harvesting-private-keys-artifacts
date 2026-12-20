#include "shim.h"

#include <cmath>
#include <cstdlib>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <flatter/computation_context.h>
#include <flatter/data/lattice.h>
#include <flatter/data/matrix.h>
#include <flatter/flatter.h>
#include <flatter/problems.h>

#include <fplll.h>

namespace lattice_ffi {
static void ensure_flatter_init() {
    static bool done = false;
    if (!done) {
        flatter::initialize();
        done = true;
    }
}

rust::String reduce_flatter(rust::Str matrix, double rhf) {
    ensure_flatter_init();
    std::string in(matrix);
    std::istringstream iss(in);
    flatter::Lattice L;
    iss >> L;
    if (!iss) {
        throw std::runtime_error("flatter: malformed input lattice");
    }
    double alpha;
    if (rhf <= 0.0) {
        alpha = 0.06250805094100162;
    } else {
        alpha = 2.0 * std::log2(rhf);
    }
    flatter::ComputationContext cc(1);
    flatter::Matrix U(flatter::ElementType::MPZ, L.basis().ncols(), L.rank());
    auto goal = flatter::LatticeReductionGoal::from_slope(L.rank(), alpha);
    flatter::LatticeReductionParams params(L, U, 1.02);
    params.goal = goal;
    flatter::LatticeReduction latred(params, cc);
    latred.solve();
    L.update_rank();
    std::ostringstream oss;
    oss << L;
    return rust::String(oss.str());
}

rust::String reduce_lll(rust::Str matrix, double delta, double eta) {
    std::string in(matrix);
    std::istringstream iss(in);
    fplll::ZZ_mat<mpz_t> b;
    iss >> b;
    if (!iss) {
        throw std::runtime_error("lll: malformed input lattice");
    }
    double d = delta > 0.0 ? delta : fplll::LLL_DEF_DELTA;
    double e = eta > 0.0 ? eta : fplll::LLL_DEF_ETA;
    int status = fplll::lll_reduction(b, d, e);
    if (status != fplll::RED_SUCCESS) {
        throw std::runtime_error(std::string("lll failed: ") + fplll::get_red_status_str(status));
    }
    std::ostringstream oss;
    oss << b;
    return rust::String(oss.str());
}

static std::vector<fplll::Strategy> &cached_strategies(const std::string &path) {
    static std::map<std::string, std::vector<fplll::Strategy>> cache;
    auto it = cache.find(path);
    if (it == cache.end()) {
        it = cache.emplace(path, fplll::load_strategies_json(path)).first;
    }
    return it->second;
}

rust::String reduce_bkz(rust::Str matrix, uint32_t block_size, uint32_t max_loops,
                        uint32_t precision) {
    std::string in(matrix);
    std::istringstream iss(in);
    fplll::ZZ_mat<mpz_t> b;
    iss >> b;
    if (!iss) {
        throw std::runtime_error("bkz: malformed input lattice");
    }
    int flags = fplll::BKZ_DEFAULT;
    if (max_loops > 0) {
        flags |= fplll::BKZ_MAX_LOOPS;
    }
    const char *strat_env = std::getenv("BN_FPLLL_STRATEGY");
    std::string strat_path = strat_env != nullptr
                                 ? std::string(strat_env)
                                 : fplll::strategy_full_path(fplll::default_strategy());
    std::vector<fplll::Strategy> &strategies = cached_strategies(strat_path);
    fplll::BKZParam param(static_cast<int>(block_size), strategies, fplll::LLL_DEF_DELTA, flags,
                          static_cast<int>(max_loops));
    fplll::FloatType ft = precision > 0 ? fplll::FT_MPFR : fplll::FT_DEFAULT;
    int status = fplll::bkz_reduction(&b, nullptr, param, ft, static_cast<int>(precision));
    if (status != fplll::RED_SUCCESS) {
        throw std::runtime_error(std::string("bkz failed: ") + fplll::get_red_status_str(status));
    }
    std::ostringstream oss;
    oss << b;
    return rust::String(oss.str());
}

}
