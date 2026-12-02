"""Campaign grouping and split-invariant tests (S1-S4)."""

import pandas as pd
import pytest

from arxai.campaigns import assign_campaign_ids, campaign_stats
from arxai.splits import (
    s1_random,
    s2_campaign_grouped,
    s3_temporal,
    s4_leave_one_source_out,
)


def _frame():
    dup_text = ("the quarterly planning meeting minutes are attached for "
                "your records and review this week")
    rows = [
        # campaign A: shared sender registrable domain
        ("CEO <ceo@corp-notify.example>",
         "board approves the new office lease agreement this week",
         "2025-01-05", "s1"),
        ("Billing <billing@corp-notify.example>",
         "invoice for march services has been generated and sent",
         "2025-01-06", "s1"),
        # campaign C: near-duplicate pair (identical text)
        ("Fred <fred@personal.example>", dup_text, "2025-02-10", "s2"),
        ("Fred2 <fred@other.example>", dup_text, "2025-02-11", "s2"),
        # singletons
        ("Am <a@merch.example>",
         "your parcel was shipped today via courier service",
         "2025-03-12", "s3"),
        ("Bn <b@news.example>",
         "weekly digest of technology headlines and analysis",
         "2025-04-13", "s4"),
        ("Cn <c@school.example>",
         "semester registration opens next monday for students",
         "2025-05-14", "s4"),
        ("Dn <d@travel.example>",
         "flight checkin opens forty eight hours before departure",
         "2025-06-15", "s5"),
    ]
    return pd.DataFrame(rows, columns=["sender", "body_text", "date", "source"])


def test_sender_domain_and_duplicates_group():
    df = assign_campaign_ids(_frame())
    corp = df[df["sender"].str.contains("corp-notify")]
    assert corp["campaign_id"].nunique() == 1
    dups = df[df["body_text"].str.startswith("the quarterly")]
    assert dups["campaign_id"].nunique() == 1
    stats = campaign_stats(df)
    assert stats["n_messages"] == 8
    assert stats["n_campaigns"] == 6


def test_grouping_deterministic():
    ids1 = assign_campaign_ids(_frame())["campaign_id"]
    ids2 = assign_campaign_ids(_frame())["campaign_id"]
    assert (ids1 == ids2).all()


def _disjoint(parts):
    sets = [set(p["campaign_id"]) for p in parts.values()]
    assert not (sets[0] & sets[1] or sets[0] & sets[2] or sets[1] & sets[2])
    return sets


def test_s2_no_campaign_leakage():
    df = assign_campaign_ids(_frame())
    parts = s2_campaign_grouped(df, seed=3)
    sets = _disjoint(parts)
    assert set().union(*sets) == set(df["campaign_id"])
    assert sum(len(p) for p in parts.values()) == len(df)


def test_s3_temporal_orders_campaigns():
    df = assign_campaign_ids(_frame())
    parts = s3_temporal(df)
    _disjoint(parts)
    medians = df.groupby("campaign_id")["date"].apply(
        lambda s: pd.to_datetime(s).median())
    train_med = medians.loc[parts["train"]["campaign_id"].unique()]
    val_med = medians.loc[parts["val"]["campaign_id"].unique()]
    test_med = medians.loc[parts["test"]["campaign_id"].unique()]
    assert train_med.max() <= val_med.min()
    if len(test_med):
        assert val_med.max() <= test_med.min()


def test_s3_raises_when_dates_missing():
    df = assign_campaign_ids(_frame())
    df.loc[df.index[:3], "date"] = None
    with pytest.raises(ValueError):
        s3_temporal(df)


def test_s4_leave_one_source_out():
    df = _frame()
    out = s4_leave_one_source_out(df)
    for source, parts in out.items():
        assert (parts["test"]["source"] == source).all()
        assert (parts["train"]["source"] != source).all()


def test_s1_random_preserves_total():
    df = _frame()
    parts = s1_random(df, seed=3)
    assert sum(len(p) for p in parts.values()) == len(df)


def test_external_holdout_isolates_all_four_partitions():
    from itertools import combinations

    df = assign_campaign_ids(_frame())
    duplicate = df.iloc[[0]].assign(source="s3")
    parts = s4_leave_one_source_out(pd.concat([df, duplicate]))["s3"]
    for left, right in combinations(parts.values(), 2):
        assert set(left.campaign_id).isdisjoint(right.campaign_id)
    assert all(len(part) for part in parts.values())
