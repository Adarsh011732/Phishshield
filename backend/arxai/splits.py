"""S1-S4 split construction (v4.0 sections 26.2, 27).

S1 random (comparison only), S2 campaign-grouped, S3 temporal
(train earlier, validate then test later), S4 leave-one-source-out.

Invariants:
- no campaign_id appears in two of train/val/test (S2, S3);
- thresholds must be chosen on validation only, then frozen (v4.0
  section 25.2) - enforced by convention, not here.
"""

from __future__ import annotations

import pandas as pd

from arxai import SPLITS_VERSION

PROPORTIONS = (0.70, 0.15, 0.15)


def _campaign_order_split(df: pd.DataFrame, order_values: pd.Series,
                          seed: int) -> dict[str, pd.DataFrame]:
    """Split unique groups (order_values indexed by campaign_id) into
    train/val/test by proportion; return message-level frames."""
    groups = order_values.drop_duplicates().sample(
        frac=1.0, random_state=seed
    ).tolist()
    n = len(groups)
    n_train = int(round(PROPORTIONS[0] * n))
    n_val = int(round(PROPORTIONS[1] * n))
    sets = {
        "train": set(groups[:n_train]),
        "val": set(groups[n_train:n_train + n_val]),
        "test": set(groups[n_train + n_val:]),
    }
    assert sets["train"] | sets["val"] | sets["test"] == set(groups)
    assert not (sets["train"] & sets["val"] or sets["train"] & sets["test"]
                or sets["val"] & sets["test"])
    out = {}
    for name, group_set in sets.items():
        part = df[df["campaign_id"].isin(group_set)]
        assert set(part["campaign_id"]) == group_set
        out[name] = part.reset_index(drop=True)
    return out


def s1_random(df: pd.DataFrame, seed: int = 13) -> dict[str, pd.DataFrame]:
    """Random message-level split (S1). Comparison only - results on S1
    overstate performance and must never be headlined (v4.0 gap G3)."""
    shuffled = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    n = len(shuffled)
    n_train = int(round(PROPORTIONS[0] * n))
    n_val = int(round(PROPORTIONS[1] * n))
    return {
        "train": shuffled.iloc[:n_train].reset_index(drop=True),
        "val": shuffled.iloc[n_train:n_train + n_val].reset_index(drop=True),
        "test": shuffled.iloc[n_train + n_val:].reset_index(drop=True),
    }


def s2_campaign_grouped(df: pd.DataFrame, seed: int = 13) -> dict[str, pd.DataFrame]:
    """Grouped split by campaign_id (S2)."""
    order = pd.Series(df["campaign_id"].values,
                      index=df["campaign_id"].values)
    return _campaign_order_split(df, order, seed)


def s3_temporal(df: pd.DataFrame, date_col: str = "date",
                max_missing: float = 0.50, min_source_coverage: float = 0.50) -> dict[str, pd.DataFrame]:
    """Split on distinct timestamps and quarantine whole ambiguous campaigns.

    Args:
        df: DataFrame with date_col and campaign_id
        max_missing: maximum fraction of missing dates overall (default 50%)
        min_source_coverage: minimum fraction of non-null dates per source to include it
    """
    dates = pd.to_datetime(df[date_col], errors="coerce", utc=True, format="mixed")
    if df["campaign_id"].isna().any():
        raise ValueError("missing campaign identity")

    # Filter to sources with sufficient date coverage
    source_coverage = df.groupby("source")[date_col].apply(lambda x: x.notna().mean())
    good_sources = source_coverage[source_coverage >= min_source_coverage].index.tolist()
    if not good_sources:
        raise ValueError("no sources meet minimum date coverage")
    df_filtered = df[df["source"].isin(good_sources)].copy()
    dates = pd.to_datetime(df_filtered[date_col], errors="coerce", utc=True, format="mixed")

    if dates.isna().mean() > max_missing:
        raise ValueError(f"too many missing dates after source filtering ({dates.isna().mean():.1%})")

    times = dates.dropna().drop_duplicates().sort_values().tolist()
    if len(times) < 3:
        raise ValueError("three distinct timestamps required")

    first = min(len(times) - 2, max(1, round(len(times) * PROPORTIONS[0])))
    second = min(len(times) - 1, max(first + 1, round(len(times) * sum(PROPORTIONS[:2]))))
    val_start, test_start = times[first], times[second]

    unknown = df_filtered.loc[dates.isna(), "campaign_id"]
    bounds = dates.groupby(df_filtered["campaign_id"]).agg(["min", "max"])
    usable = bounds.loc[~bounds.index.isin(unknown)]
    masks = {
        "train": usable["max"] < val_start,
        "val": (usable["min"] >= val_start) & (usable["max"] < test_start),
        "test": usable["min"] >= test_start,
    }
    parts = {}
    for name, mask in masks.items():
        part = df_filtered[df_filtered["campaign_id"].isin(usable.index[mask])]
        if part.empty:
            raise ValueError(f"no eligible {name} rows after temporal quarantine")
        parts[name] = part.reset_index(drop=True)
    return parts


def s4_leave_one_source_out(df: pd.DataFrame, seed: int = 13) -> dict:
    """Hold out a whole source and reserve distinct development campaigns.

    val is for model selection, calibration for operating thresholds.
    Rows linked to test campaigns in other sources are excluded.
    """
    from arxai.campaigns import assign_campaign_ids

    if "campaign_id" not in df:
        df = assign_campaign_ids(df)
    if df[["source", "campaign_id"]].isna().any().any():
        raise ValueError("S4 requires source and campaign IDs on every row")
    out = {}
    for source, test in df.groupby("source", sort=True):
        develop = df.loc[~df["campaign_id"].isin(test["campaign_id"])]
        for key in ("sha256", "id"):
            if key in df:
                develop = develop.loc[~develop[key].isin(test[key].dropna())]
                if develop[key].dropna().duplicated().any():
                    raise ValueError(f"deduplicate development {key} before S4")
        groups = pd.Series(sorted(develop["campaign_id"].unique())).sample(
            frac=1, random_state=seed).tolist()
        if len(groups) < 3:
            raise ValueError(f"source {source!r} leaves fewer than three development campaigns")
        reserve = max(1, round(len(groups) * 0.15))
        parts = {}
        for name, ids in (("val", groups[:reserve]),
                          ("calibration", groups[reserve:2 * reserve]),
                          ("train", groups[2 * reserve:])):
            parts[name] = develop[develop["campaign_id"].isin(ids)].reset_index(drop=True)
        parts["test"] = test.reset_index(drop=True)
        out[source] = parts
    return out


def make_splits(df: pd.DataFrame, which: str = "all", seed: int = 13) -> dict:
    """Convenience wrapper returning {"s1": ..., "s2": ..., "s3": ...} and
    (if multiple sources exist) "s4"."""
    versions = {"version": SPLITS_VERSION}
    result = {"meta": versions}
    if which in ("all", "s1"):
        result["s1"] = s1_random(df, seed)
    if which in ("all", "s2"):
        result["s2"] = s2_campaign_grouped(df, seed)
    if which in ("all", "s3"):
        try:
            result["s3"] = s3_temporal(df)
        except ValueError:
            result["s3"] = None   # temporal not claimable; documented per v4.0
    if which in ("all", "s4") and df["source"].nunique() > 1:
        result["s4"] = s4_leave_one_source_out(df, seed)
    return result
