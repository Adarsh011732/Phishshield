"""AR-XAI PhishGuard research core (Track A).

Phase-1 scaffold implementing the v4.0 research foundation:
ingestion with SHA-256 manifests, deterministic Unicode normalisation,
campaign grouping, S1-S4 splits, fixed-FPR metrics, the TF-IDF baseline,
and the first payload-preserving attack generators (E4 start).

No experimental results exist yet; this package is infrastructure only.
Every artifact produced here records a version constant so decisions can
be replayed (v4.0 sections 21, 29.2).
"""

__version__ = "0.2.0"

NORMALIZER_VERSION = "n-0.2.0"   # arxai.normalizer
PARSER_VERSION = "p-0.3.0"       # arxai.parse_email
FEATURES_VERSION = "f-0.2.0"     # arxai.features
CAMPAIGN_VERSION = "c-0.1.0"     # arxai.campaigns
SPLITS_VERSION = "s-0.3.0"       # arxai.splits
