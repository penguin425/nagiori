use super::*;

const OWNER: [u8; 32] = [1; 32];
const RENEW: [u8; 32] = [2; 32];
const NET: &str = "test-network";
const NOW: u64 = 1_700_000_000;

fn snapshot(generation: u64, payload: &str) -> Result<Snapshot> {
    let manifest = sign(
        payload.into(),
        NET,
        generation,
        NOW,
        30 * DAY,
        &public(&RENEW),
        &OWNER,
    )?;
    let lease = renew(&manifest, NET, &public(&OWNER), &RENEW, NOW, DAY)?;
    Ok(Snapshot { manifest, lease })
}

fn check(s: &Snapshot, now: u64, prior: Option<&HighWater>) -> Result<HighWater> {
    verify(s, NET, &public(&OWNER), now, prior)
}

#[test]
fn roundtrip_replay_and_renewal() -> Result<()> {
    let s = snapshot(1, r#"{"foo":"日本語"}"#)?;
    let json = serde_json::to_string_pretty(&s)?;
    assert_eq!(serde_json::from_str::<Snapshot>(&json)?, s);
    let first = check(&s, NOW, None)?;
    let persisted = serde_json::from_slice(&serde_json::to_vec(&first)?)?;
    let replayed = check(&s, NOW + 10, Some(&persisted))?;
    assert_eq!(replayed.expires, NOW + DAY);
    assert!(check(&s, NOW + 9, Some(&replayed)).is_err());
    let lease = renew(&s.manifest, NET, &public(&OWNER), &RENEW, NOW + 10, DAY)?;
    let renewed = Snapshot {
        manifest: s.manifest.clone(),
        lease,
    };
    let next = check(&renewed, NOW + 10, Some(&replayed))?;
    assert_eq!(next.expires, NOW + 10 + DAY);
    assert!(check(&s, NOW + 10, Some(&next)).is_err());
    assert!(check(&s, NOW + DAY, None).is_err());
    check(&renewed, NOW + DAY, Some(&next))?;
    Ok(())
}

#[test]
fn rejects_inconsistent_or_older_documents() -> Result<()> {
    let s = snapshot(1, "{}")?;
    let mut other = snapshot(1, "{ }")?;
    let prior = check(&s, NOW, None)?;
    assert!(check(&other, NOW, Some(&prior)).is_err());
    other.lease = s.lease.clone();
    assert!(check(&other, NOW, None).is_err());
    let mut conflict = s.clone();
    conflict.lease = renew(&s.manifest, NET, &public(&OWNER), &RENEW, NOW, 60)?;
    assert!(check(&conflict, NOW, Some(&prior)).is_err());
    let newer = snapshot(2, "{}")?;
    let state = check(&newer, NOW, Some(&prior))?;
    assert!(check(&s, NOW, Some(&state)).is_err());
    Ok(())
}

#[test]
fn binds_network_and_owner_on_each_side() -> Result<()> {
    let s = snapshot(1, "{}")?;
    let owner = public(&OWNER);
    let wrong = public(&[3; 32]);
    assert!(verify(&s, "other", &owner, NOW, None).is_err());
    assert!(verify(&s, NET, &wrong, NOW, None).is_err());
    assert!(renew(&s.manifest, "other", &owner, &RENEW, NOW, 60).is_err());
    assert!(renew(&s.manifest, NET, &wrong, &RENEW, NOW, 60).is_err());
    assert!(renew(&s.manifest, NET, &owner, &OWNER, NOW, 60).is_err());
    let mut state = check(&s, NOW, None)?;
    state.owner_pub = hex::encode(wrong);
    assert!(check(&s, NOW, Some(&state)).is_err());
    state.owner_pub = hex::encode(owner);
    state.network = "other".into();
    assert!(check(&s, NOW, Some(&state)).is_err());
    Ok(())
}

#[test]
fn invalid_signatures_fail_on_both_paths() -> Result<()> {
    let mut s = snapshot(1, "{}")?;
    let mut fake = s.clone();
    fake.manifest.payload = "[]".into();
    assert!(renew(&fake.manifest, NET, &public(&OWNER), &RENEW, NOW, 10).is_err());
    assert!(check(&fake, NOW, None).is_err());
    fake = s.clone();
    fake.lease.expires -= 1;
    assert!(check(&fake, NOW, None).is_err());
    s.lease.signature = "00".repeat(64);
    assert!(check(&s, NOW, None).is_err());
    s.manifest.signature.truncate(17);
    assert!(renew(&s.manifest, NET, &public(&OWNER), &RENEW, NOW, 10).is_err());
    Ok(())
}

#[test]
fn rejects_invalid_delegations() {
    let issue = |net, generation, now, ttl, key: [u8; 32]| {
        sign("{}".into(), net, generation, now, ttl, &key, &OWNER)
    };
    let key = public(&RENEW);
    assert!(issue("", 1, NOW, 60, key).is_err());
    assert!(issue(NET, 0, NOW, 60, key).is_err());
    assert!(issue(NET, 1, NOW, 0, key).is_err());
    assert!(issue(NET, 1, NOW, 30 * DAY + 1, key).is_err());
    assert!(issue(NET, 1, u64::MAX, 1, key).is_err());
    assert!(issue(NET, 1, NOW, 60, public(&OWNER)).is_err());
    assert!(issue(NET, 1, NOW, 60, [0; 32]).is_err());
    assert!(sign(" ".repeat(MAX_PAYLOAD + 1), NET, 1, NOW, 60, &key, &OWNER).is_err());
}

#[test]
fn lease_bounds_are_checked_even_if_issuer_signed() -> Result<()> {
    let mut s = snapshot(1, "{}")?;
    let owner = public(&OWNER);
    assert!(check(&s, NOW - 1, None).is_err());
    assert!(renew(&s.manifest, NET, &owner, &RENEW, NOW, 0).is_err());
    assert!(renew(&s.manifest, NET, &owner, &RENEW, NOW, DAY + 1).is_err());
    let last_second = s.manifest.expires - 1;
    s.lease = renew(&s.manifest, NET, &owner, &RENEW, last_second, DAY)?;
    assert_eq!(s.lease.expires, s.manifest.expires);
    check(&s, last_second, None)?;
    assert!(check(&s, last_second + 1, None).is_err());
    assert!(check(&s, last_second - 1, None).is_err());
    for (issued, expires, now) in [
        (NOW - 1, NOW + 5, NOW),
        (NOW, NOW + DAY + 1, NOW),
        (last_second, last_second + 2, last_second),
        (u64::MAX, 0, NOW),
    ] {
        s.lease.issued = issued;
        s.lease.expires = expires;
        s.lease.signature = hex::encode(
            SigningKey::from_bytes(&RENEW)
                .sign(&s.lease.message()?)
                .to_bytes(),
        );
        assert!(check(&s, now, None).is_err());
    }
    Ok(())
}

#[test]
fn rejects_unknown_and_duplicate_fields() -> Result<()> {
    let s = snapshot(1, "{}")?;
    let json = serde_json::to_string(&s)?;
    let unknown = json.replacen('{', r#"{"unsupported":1,"#, 1);
    assert!(serde_json::from_str::<Snapshot>(&unknown).is_err());
    let duplicate = json.replace(r#""generation":1"#, r#""generation":1,"generation":1"#);
    assert!(serde_json::from_str::<Snapshot>(&duplicate).is_err());
    Ok(())
}

const OWNER_PQ: [u8; 32] = [3; 32];
const RENEW_PQ: [u8; 32] = [4; 32];

fn hybrid(generation: u64) -> Result<Snapshot> {
    let manifest = sign_pq(
        "{}".into(),
        NET,
        generation,
        NOW,
        30 * DAY,
        &public(&RENEW),
        &OWNER,
        &pq_public(&RENEW_PQ),
        &OWNER_PQ,
    )?;
    let lease = issue_hybrid(&manifest, NOW)?;
    Ok(Snapshot { manifest, lease })
}

fn issue_hybrid(m: &Manifest, now: u64) -> Result<Lease> {
    renew_pq(
        m,
        NET,
        &public(&OWNER),
        &RENEW,
        now,
        DAY,
        &pq_public(&OWNER_PQ),
        &RENEW_PQ,
    )
}

fn check_hybrid(s: &Snapshot, now: u64, prior: Option<&HighWater>) -> Result<HighWater> {
    verify_pq(s, NET, &public(&OWNER), now, prior, &pq_public(&OWNER_PQ))
}

#[test]
fn legacy_wire_and_transcripts_unchanged() -> Result<()> {
    let s = snapshot(1, "{}")?;
    let m = &s.manifest;
    let l = &s.lease;
    assert_eq!(
        m.message()?,
        serde_json::to_vec(&(
            "mesh-vpn/manifest",
            1,
            NET,
            1,
            NOW,
            NOW + 30 * DAY,
            hex::encode(public(&RENEW)),
            "{}"
        ))?
    );
    assert_eq!(
        l.message()?,
        serde_json::to_vec(&(
            "mesh-vpn/lease",
            1,
            NET,
            1,
            &l.manifest_hash,
            NOW,
            NOW + DAY
        ))?
    );
    let json = serde_json::to_value(&s)?;
    assert!(json["manifest"].get("renew_pq").is_none());
    for part in ["manifest", "lease"] {
        assert!(json[part].get("pq_signature").is_none());
        let mut null = json.clone();
        null[part]["pq_signature"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Snapshot>(null).is_err());
    }
    let prior = check(&s, NOW, None)?;
    assert!(serde_json::to_value(&prior)?.get("owner_pq").is_none());
    let mut extra = s.clone();
    extra.manifest.pq_signature = Some(String::new());
    assert!(check(&extra, NOW, None).is_err());
    extra = s.clone();
    extra.manifest.renew_pq = Some(pq_public(&RENEW_PQ));
    assert!(check(&extra, NOW, None).is_err());
    extra = s;
    extra.lease.pq_signature = Some(String::new());
    assert!(check(&extra, NOW, None).is_err());
    Ok(())
}

#[test]
fn hybrid_roundtrip_and_lease_rollback() -> Result<()> {
    let s = hybrid(2)?;
    assert_eq!((s.manifest.version, s.lease.version), (2, 2));
    assert_eq!(s.manifest.renew_pq.as_deref().map(str::len), Some(3904));
    assert_eq!(s.manifest.pq_signature.as_deref().map(str::len), Some(6618));
    assert_eq!(s.lease.pq_signature.as_deref().map(str::len), Some(6618));
    assert_eq!(
        serde_json::from_slice::<Snapshot>(&serde_json::to_vec(&s)?)?,
        s
    );
    let prior = check_hybrid(&s, NOW, None)?;
    assert_eq!(prior.owner_pq, Some(pq_public(&OWNER_PQ)));
    let prior = serde_json::from_slice(&serde_json::to_vec(&prior)?)?;
    let mut newer = s.clone();
    newer.lease = issue_hybrid(&s.manifest, NOW + 60)?;
    let state = check_hybrid(&newer, NOW + 60, Some(&prior))?;
    assert!(check_hybrid(&s, NOW + 60, Some(&state)).is_err());
    assert!(check_hybrid(&newer, NOW + 60 + DAY, None).is_err());
    assert!(check_hybrid(&hybrid(1)?, NOW + 60, Some(&state)).is_err());
    Ok(())
}

#[test]
fn refuses_profile_changes_in_both_directions() -> Result<()> {
    let old = snapshot(1, "{}")?;
    let new = hybrid(2)?;
    assert!(check(&new, NOW, None).is_err());
    assert!(check_hybrid(&old, NOW, None).is_err());
    assert!(renew(&new.manifest, NET, &public(&OWNER), &RENEW, NOW, DAY).is_err());
    assert!(issue_hybrid(&old.manifest, NOW).is_err());

    let legacy_state = check(&old, NOW, None)?;
    let hybrid_state = check_hybrid(&new, NOW, None)?;
    assert!(check_hybrid(&new, NOW, Some(&legacy_state)).is_err());
    assert!(check(&snapshot(3, "{}")?, NOW, Some(&hybrid_state)).is_err());
    let mut switched_pin = hybrid_state;
    switched_pin.owner_pq = Some(pq_public(&[5; 32]));
    assert!(check_hybrid(&new, NOW, Some(&switched_pin)).is_err());

    let mut stripped = new;
    stripped.manifest.version = 1;
    stripped.manifest.renew_pq = None;
    stripped.manifest.pq_signature = None;
    stripped.lease.version = 1;
    stripped.lease.pq_signature = None;
    assert!(check(&stripped, NOW, None).is_err());
    assert!(check_hybrid(&stripped, NOW, None).is_err());
    Ok(())
}

#[test]
fn all_four_signatures_are_mandatory() -> Result<()> {
    let s = hybrid(1)?;
    let other = hybrid(2)?;
    // Each substitution uses a real signature by the correct key on a
    // different transcript. The other three signatures are untouched.
    let mut t = s.clone();
    t.manifest.signature = other.manifest.signature;
    assert!(check_hybrid(&t, NOW, None).is_err());
    assert!(issue_hybrid(&t.manifest, NOW).is_err());
    t = s.clone();
    t.manifest.pq_signature = other.manifest.pq_signature;
    assert!(check_hybrid(&t, NOW, None).is_err());
    assert!(issue_hybrid(&t.manifest, NOW).is_err());
    t = s.clone();
    t.lease.signature = other.lease.signature;
    assert!(check_hybrid(&t, NOW, None).is_err());
    t = s.clone();
    t.lease.pq_signature = other.lease.pq_signature;
    assert!(check_hybrid(&t, NOW, None).is_err());

    for (part, field) in [
        ("manifest", "renew_pq"),
        ("manifest", "pq_signature"),
        ("lease", "pq_signature"),
    ] {
        let mut json = serde_json::to_value(&s)?;
        json[part].as_object_mut().context("object")?.remove(field);
        let stripped = serde_json::from_value(json)?;
        assert!(check_hybrid(&stripped, NOW, None).is_err());
    }
    Ok(())
}

#[test]
fn pins_hybrid_owner_and_delegated_signers() -> Result<()> {
    let s = hybrid(1)?;
    let owner = public(&OWNER);
    let pq_owner = pq_public(&OWNER_PQ);
    let wrong = [5; 32];
    let pq_wrong = pq_public(&wrong);
    assert!(verify_pq(&s, NET, &owner, NOW, None, &pq_wrong).is_err());
    assert!(verify_pq(&s, NET, &public(&wrong), NOW, None, &pq_owner).is_err());
    let issue = |ed, pq, key| renew_pq(&s.manifest, NET, &owner, ed, NOW, 5, pq, key);
    assert!(issue(&RENEW, &pq_wrong, &RENEW_PQ).is_err());
    assert!(issue(&RENEW, &pq_owner, &wrong).is_err());
    assert!(issue(&wrong, &pq_owner, &RENEW_PQ).is_err());
    assert!(issue(&RENEW, &pq_owner, &RENEW).is_err());
    let create = |renewal: &str, seed: &[u8; 32]| {
        sign_pq(
            "{}".into(),
            NET,
            1,
            NOW,
            DAY,
            &public(&RENEW),
            &OWNER,
            renewal,
            seed,
        )
    };
    assert!(create(&pq_owner, &OWNER_PQ).is_err());
    assert!(create(&pq_wrong, &OWNER).is_err());
    assert!(create(&pq_wrong, &RENEW).is_err());
    assert!(create(&pq_public(&OWNER), &OWNER_PQ).is_err());
    assert!(create(&pq_wrong.to_uppercase(), &OWNER_PQ).is_err());
    assert!(create("00", &OWNER_PQ).is_err());
    let mut tampered = s;
    tampered.manifest.renew_pq = Some(pq_wrong);
    assert!(check_hybrid(&tampered, NOW, None).is_err());
    assert!(issue_hybrid(&tampered.manifest, NOW).is_err());
    Ok(())
}

fn auto_snapshot(generation: u64) -> Result<Snapshot> {
    let manifest = sign_auto(
        "{}".into(),
        NET,
        generation,
        NOW,
        30 * DAY,
        &public(&RENEW),
        &OWNER,
        &pq87_public(&RENEW_PQ),
        &OWNER_PQ,
    )?;
    let lease = auto_lease(&manifest, NOW)?;
    Ok(Snapshot { manifest, lease })
}

fn auto_lease(m: &Manifest, now: u64) -> Result<Lease> {
    renew_auto(
        m,
        NET,
        &public(&OWNER),
        &RENEW,
        now,
        DAY,
        &pq87_public(&OWNER_PQ),
        &RENEW_PQ,
    )
}

fn check_auto(s: &Snapshot, now: u64, prior: Option<&HighWater>) -> Result<HighWater> {
    verify_auto(s, NET, &public(&OWNER), now, prior, &pq87_public(&OWNER_PQ))
}

#[test]
fn v3_roundtrip_binds_domains_and_freshness() -> Result<()> {
    let s = auto_snapshot(1)?;
    assert_eq!((s.manifest.version, s.lease.version), (3, 3));
    assert_eq!(s.manifest.renew_pq.as_deref().map(str::len), Some(5184));
    assert_eq!(s.manifest.pq_signature.as_deref().map(str::len), Some(9254));
    assert_eq!(s.lease.pq_signature.as_deref().map(str::len), Some(9254));
    assert!(s
        .manifest
        .message()?
        .starts_with(br#"["mesh-vpn/manifest/ed25519+ml-dsa-87",3,"#));
    assert!(s
        .lease
        .message()?
        .starts_with(br#"["mesh-vpn/lease/ed25519+ml-dsa-87",3,"#));
    let decoded = serde_json::from_slice::<Snapshot>(&serde_json::to_vec(&s)?)?;
    let prior = check_auto(&decoded, NOW, None)?;
    assert_eq!(prior.owner_pq, Some(pq87_public(&OWNER_PQ)));
    let mut newer = s.clone();
    newer.lease = auto_lease(&s.manifest, NOW + 1)?;
    let mark = check_auto(&newer, NOW + 1, Some(&prior))?;
    assert!(check_auto(&s, NOW + 1, Some(&mark)).is_err());
    assert!(check_auto(&newer, NOW + DAY + 1, None).is_err());
    Ok(())
}

#[test]
fn v3_never_selects_a_profile_from_the_pin_length_or_document() -> Result<()> {
    let v1 = snapshot(1, "{}")?;
    let v2 = hybrid(2)?;
    let v3 = auto_snapshot(3)?;
    let owner = public(&OWNER);
    let pin65 = pq_public(&OWNER_PQ);
    let pin87 = pq87_public(&OWNER_PQ);
    // Pass the pin corresponding to the document to an incompatible API.
    assert!(verify_auto(&v2, NET, &owner, NOW, None, &pin65).is_err());
    assert!(verify_pq(&v3, NET, &owner, NOW, None, &pin87).is_err());
    assert!(renew_auto(
        &v2.manifest,
        NET,
        &owner,
        &RENEW,
        NOW,
        DAY,
        &pin65,
        &RENEW_PQ
    )
    .is_err());
    assert!(renew_pq(
        &v3.manifest,
        NET,
        &owner,
        &RENEW,
        NOW,
        DAY,
        &pin87,
        &RENEW_PQ
    )
    .is_err());
    assert!(verify_auto(&v3, NET, &owner, NOW, None, &pin65).is_err());
    assert!(verify_pq(&v2, NET, &owner, NOW, None, &pin87).is_err());
    assert!(check(&v3, NOW, None).is_err());
    assert!(renew(&v3.manifest, NET, &owner, &RENEW, NOW, DAY).is_err());
    assert!(check_auto(&v1, NOW, None).is_err());
    assert!(auto_lease(&v1.manifest, NOW).is_err());
    // Changing the owner pin requires re-enrollment even at a newer generation.
    let prior = check_hybrid(&v2, NOW, None)?;
    assert!(check_auto(&v3, NOW, Some(&prior)).is_err());
    let prior = check_auto(&v3, NOW, None)?;
    assert!(check_hybrid(&hybrid(4)?, NOW, Some(&prior)).is_err());
    let mut forged = v2;
    forged.manifest.version = 3;
    forged.lease.version = 3;
    forged.manifest.renew_pq = Some(pq87_public(&RENEW_PQ));
    assert!(check_auto(&forged, NOW, None).is_err());
    Ok(())
}

#[test]
fn v3_requires_each_owner_and_renewal_signature() -> Result<()> {
    let valid = auto_snapshot(1)?;
    let other = auto_snapshot(2)?;
    let mut t = valid.clone();
    t.manifest.signature = other.manifest.signature;
    assert!(check_auto(&t, NOW, None).is_err());
    assert!(auto_lease(&t.manifest, NOW).is_err());
    t = valid.clone();
    t.manifest.pq_signature = other.manifest.pq_signature;
    assert!(check_auto(&t, NOW, None).is_err());
    assert!(auto_lease(&t.manifest, NOW).is_err());
    t = valid.clone();
    t.lease.signature = other.lease.signature;
    assert!(check_auto(&t, NOW, None).is_err());
    t = valid.clone();
    t.lease.pq_signature = other.lease.pq_signature;
    assert!(check_auto(&t, NOW, None).is_err());
    t.lease.pq_signature = None;
    assert!(check_auto(&t, NOW, None).is_err());
    t = valid;
    t.manifest.pq_signature = None;
    assert!(check_auto(&t, NOW, None).is_err());
    Ok(())
}

#[test]
fn v3_requires_authorized_ml_dsa_87_signers() -> Result<()> {
    let s = auto_snapshot(1)?;
    let owner = public(&OWNER);
    let wrong = [8; 32];
    let wrong_pin = pq87_public(&wrong);
    assert!(verify_auto(&s, NET, &owner, NOW, None, &wrong_pin).is_err());
    assert!(renew_auto(
        &s.manifest,
        NET,
        &owner,
        &RENEW,
        NOW,
        DAY,
        &wrong_pin,
        &RENEW_PQ
    )
    .is_err());
    assert!(renew_auto(
        &s.manifest,
        NET,
        &owner,
        &RENEW,
        NOW,
        DAY,
        &pq87_public(&OWNER_PQ),
        &wrong
    )
    .is_err());
    let create = |renewal: &str| {
        sign_auto(
            "{}".into(),
            NET,
            1,
            NOW,
            DAY,
            &public(&RENEW),
            &OWNER,
            renewal,
            &OWNER_PQ,
        )
    };
    assert!(create(&pq_public(&RENEW_PQ)).is_err());
    assert!(create(&pq87_public(&OWNER_PQ)).is_err());
    assert!(create(&wrong_pin.to_ascii_uppercase()).is_err());
    assert!(create(&"00".repeat(2592)).is_err());
    Ok(())
}

#[test]
fn raw_node_proof_is_bound_to_key_and_message() -> Result<()> {
    let seed = [11; 32];
    let key = pq87_public(&seed);
    let msg = b"node-proof/test\x00challenge";
    let raw = sign87(&seed, msg)?;
    assert_eq!(raw.len(), 4627);
    verify87(&key, msg, &raw)?;
    assert!(verify87(&key, b"other", &raw).is_err());
    assert!(verify87(&pq87_public(&[12; 32]), msg, &raw).is_err());
    assert!(verify87(&pq_public(&seed), msg, &raw).is_err());
    assert!(verify87(&key.to_ascii_uppercase(), msg, &raw).is_err());
    assert!(verify87(&key, msg, &raw[..4626]).is_err());
    let mut altered = raw;
    altered[0] ^= 1;
    assert!(verify87(&key, msg, &altered).is_err());
    altered.push(0);
    assert!(verify87(&key, msg, &altered).is_err());
    Ok(())
}
