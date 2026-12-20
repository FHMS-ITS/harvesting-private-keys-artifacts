class FundsError(Exception):
    pass


class MissingEndpointError(FundsError):
    pass


class InvalidConfigError(FundsError):
    pass


class ReconciliationError(FundsError):
    pass


class IncompleteHistoryError(FundsError):
    pass


class AddressDerivationError(FundsError):
    pass


class NodeRpcError(FundsError):
    def __init__(self, message: str, *, code: int | None) -> None:
        super().__init__(message)
        self.code = code


class SolanaRpcError(FundsError):
    def __init__(self, message: str, *, code: int | None = None) -> None:
        super().__init__(message)
        self.code = code


class EsploraError(FundsError):
    pass


class CardanoDbSyncError(FundsError):
    pass


class SolanaSnapshotError(FundsError):
    pass


class OrdError(FundsError):
    pass


class CutoffResolutionError(FundsError):
    pass


class PricingError(FundsError):
    pass
