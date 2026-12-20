from __future__ import annotations


class AnalyzeError(Exception):
    pass


class ReplayBlobError(AnalyzeError):
    pass


class SchemaDriftError(AnalyzeError):
    pass


class NormalizedConflictError(AnalyzeError):
    pass
