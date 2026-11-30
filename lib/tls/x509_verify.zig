//! Exhaustive classification of OpenSSL `X509_V_ERR_*` verify results.
//!
//! The classifier answers one narrow question: does a nonzero verify result
//! positively reject the presented peer certificate or proof, or is it an
//! inconclusive local/backend condition? It never weakens verification: every
//! nonzero result remains a failed handshake. The distinction only controls
//! whether callers may treat the failure as permanent peer evidence.

const std = @import("std");

const c = @cImport({
    @cInclude("openssl/x509_vfy.h");
});

pub const Class = enum {
    /// X509_V_OK: verification did not reject the peer.
    not_rejected,
    /// The presented certificate, chain, identity, or proof was rejected.
    peer_rejected,
    /// Local verifier state, missing revocation input, backend misuse, or an
    /// unknown future code. This is not positive evidence about the peer.
    inconclusive,
};

const peer_chain = "presented chain or proof failure";
const peer_policy = "certificate validity, policy, identity, or algorithm constraint failure";
const local_internal = "local verifier state or backend misuse";
const revocation_input = "missing, stale, or invalid revocation/OCSP input";
const backend_inconclusive = "backend-only or caller-specific state, not positive peer evidence";

// OpenSSL master added codes 96 through 104 after the OpenSSL 3.5 headers
// shipped with FreeBSD 15.1. Their numbers are stable ABI constants.
const x509_v_err_ocsp_resp_invalid = 96;
const x509_v_err_ocsp_signature_failure = 97;
const x509_v_err_ocsp_not_yet_valid = 98;
const x509_v_err_ocsp_has_expired = 99;
const x509_v_err_ocsp_no_response = 100;
const x509_v_err_crl_verify_failed = 101;
const x509_v_err_empty_authority_key_identifier = 102;
const x509_v_err_akid_issuer_serial_not_paired = 103;
const x509_v_err_duplicate_extension = 104;

pub const Entry = struct {
    code: u16,
    class: Class,
    name: []const u8,
    rationale: []const u8,
};

/// Every X509_V_ERR code defined by OpenSSL through 104. Unknown future
/// values deliberately classify as inconclusive: an unrecognized backend
/// result is not proof that the peer was rejected.
pub const entries = [_]Entry{
    .{ .code = c.X509_V_ERR_UNSPECIFIED, .class = .inconclusive, .name = "UNSPECIFIED", .rationale = "OpenSSL catch-all for errors without a specific result, including internal failure" },
    .{ .code = c.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT, .class = .peer_rejected, .name = "UNABLE_TO_GET_ISSUER_CERT", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_UNABLE_TO_GET_CRL, .class = .inconclusive, .name = "UNABLE_TO_GET_CRL", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE, .class = .peer_rejected, .name = "UNABLE_TO_DECRYPT_CERT_SIGNATURE", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE, .class = .inconclusive, .name = "UNABLE_TO_DECRYPT_CRL_SIGNATURE", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY, .class = .peer_rejected, .name = "UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_CERT_SIGNATURE_FAILURE, .class = .peer_rejected, .name = "CERT_SIGNATURE_FAILURE", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_CRL_SIGNATURE_FAILURE, .class = .inconclusive, .name = "CRL_SIGNATURE_FAILURE", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_CERT_NOT_YET_VALID, .class = .peer_rejected, .name = "CERT_NOT_YET_VALID", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_CERT_HAS_EXPIRED, .class = .peer_rejected, .name = "CERT_HAS_EXPIRED", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_CRL_NOT_YET_VALID, .class = .inconclusive, .name = "CRL_NOT_YET_VALID", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_CRL_HAS_EXPIRED, .class = .inconclusive, .name = "CRL_HAS_EXPIRED", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD, .class = .peer_rejected, .name = "ERROR_IN_CERT_NOT_BEFORE_FIELD", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD, .class = .peer_rejected, .name = "ERROR_IN_CERT_NOT_AFTER_FIELD", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD, .class = .inconclusive, .name = "ERROR_IN_CRL_LAST_UPDATE_FIELD", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD, .class = .inconclusive, .name = "ERROR_IN_CRL_NEXT_UPDATE_FIELD", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_OUT_OF_MEM, .class = .inconclusive, .name = "OUT_OF_MEM", .rationale = local_internal },
    .{ .code = c.X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT, .class = .peer_rejected, .name = "DEPTH_ZERO_SELF_SIGNED_CERT", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN, .class = .peer_rejected, .name = "SELF_SIGNED_CERT_IN_CHAIN", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, .class = .peer_rejected, .name = "UNABLE_TO_GET_ISSUER_CERT_LOCALLY", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE, .class = .peer_rejected, .name = "UNABLE_TO_VERIFY_LEAF_SIGNATURE", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_CERT_CHAIN_TOO_LONG, .class = .peer_rejected, .name = "CERT_CHAIN_TOO_LONG", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_CERT_REVOKED, .class = .peer_rejected, .name = "CERT_REVOKED", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_NO_ISSUER_PUBLIC_KEY, .class = .peer_rejected, .name = "NO_ISSUER_PUBLIC_KEY", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_PATH_LENGTH_EXCEEDED, .class = .peer_rejected, .name = "PATH_LENGTH_EXCEEDED", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_INVALID_PURPOSE, .class = .peer_rejected, .name = "INVALID_PURPOSE", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_CERT_UNTRUSTED, .class = .peer_rejected, .name = "CERT_UNTRUSTED", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_CERT_REJECTED, .class = .peer_rejected, .name = "CERT_REJECTED", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_SUBJECT_ISSUER_MISMATCH, .class = .peer_rejected, .name = "SUBJECT_ISSUER_MISMATCH", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_AKID_SKID_MISMATCH, .class = .peer_rejected, .name = "AKID_SKID_MISMATCH", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH, .class = .peer_rejected, .name = "AKID_ISSUER_SERIAL_MISMATCH", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_KEYUSAGE_NO_CERTSIGN, .class = .peer_rejected, .name = "KEYUSAGE_NO_CERTSIGN", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER, .class = .inconclusive, .name = "UNABLE_TO_GET_CRL_ISSUER", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION, .class = .peer_rejected, .name = "UNHANDLED_CRITICAL_EXTENSION", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_KEYUSAGE_NO_CRL_SIGN, .class = .inconclusive, .name = "KEYUSAGE_NO_CRL_SIGN", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION, .class = .inconclusive, .name = "UNHANDLED_CRITICAL_CRL_EXTENSION", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_INVALID_NON_CA, .class = .peer_rejected, .name = "INVALID_NON_CA", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED, .class = .peer_rejected, .name = "PROXY_PATH_LENGTH_EXCEEDED", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE, .class = .peer_rejected, .name = "KEYUSAGE_NO_DIGITAL_SIGNATURE", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED, .class = .peer_rejected, .name = "PROXY_CERTIFICATES_NOT_ALLOWED", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_INVALID_EXTENSION, .class = .peer_rejected, .name = "INVALID_EXTENSION", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_INVALID_POLICY_EXTENSION, .class = .peer_rejected, .name = "INVALID_POLICY_EXTENSION", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_NO_EXPLICIT_POLICY, .class = .peer_rejected, .name = "NO_EXPLICIT_POLICY", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_DIFFERENT_CRL_SCOPE, .class = .inconclusive, .name = "DIFFERENT_CRL_SCOPE", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE, .class = .inconclusive, .name = "UNSUPPORTED_EXTENSION_FEATURE", .rationale = "OpenSSL marks this code unused; an emitted value is backend-inconsistent" },
    .{ .code = c.X509_V_ERR_UNNESTED_RESOURCE, .class = .peer_rejected, .name = "UNNESTED_RESOURCE", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_PERMITTED_VIOLATION, .class = .peer_rejected, .name = "PERMITTED_VIOLATION", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_EXCLUDED_VIOLATION, .class = .peer_rejected, .name = "EXCLUDED_VIOLATION", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_SUBTREE_MINMAX, .class = .peer_rejected, .name = "SUBTREE_MINMAX", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_APPLICATION_VERIFICATION, .class = .inconclusive, .name = "APPLICATION_VERIFICATION", .rationale = backend_inconclusive },
    .{ .code = c.X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE, .class = .peer_rejected, .name = "UNSUPPORTED_CONSTRAINT_TYPE", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX, .class = .peer_rejected, .name = "UNSUPPORTED_CONSTRAINT_SYNTAX", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_UNSUPPORTED_NAME_SYNTAX, .class = .peer_rejected, .name = "UNSUPPORTED_NAME_SYNTAX", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_CRL_PATH_VALIDATION_ERROR, .class = .inconclusive, .name = "CRL_PATH_VALIDATION_ERROR", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_PATH_LOOP, .class = .peer_rejected, .name = "PATH_LOOP", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_SUITE_B_INVALID_VERSION, .class = .peer_rejected, .name = "SUITE_B_INVALID_VERSION", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_SUITE_B_INVALID_ALGORITHM, .class = .peer_rejected, .name = "SUITE_B_INVALID_ALGORITHM", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_SUITE_B_INVALID_CURVE, .class = .peer_rejected, .name = "SUITE_B_INVALID_CURVE", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_SUITE_B_INVALID_SIGNATURE_ALGORITHM, .class = .peer_rejected, .name = "SUITE_B_INVALID_SIGNATURE_ALGORITHM", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_SUITE_B_LOS_NOT_ALLOWED, .class = .peer_rejected, .name = "SUITE_B_LOS_NOT_ALLOWED", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_SUITE_B_CANNOT_SIGN_P_384_WITH_P_256, .class = .peer_rejected, .name = "SUITE_B_CANNOT_SIGN_P_384_WITH_P_256", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_HOSTNAME_MISMATCH, .class = .peer_rejected, .name = "HOSTNAME_MISMATCH", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_EMAIL_MISMATCH, .class = .peer_rejected, .name = "EMAIL_MISMATCH", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_IP_ADDRESS_MISMATCH, .class = .peer_rejected, .name = "IP_ADDRESS_MISMATCH", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_DANE_NO_MATCH, .class = .peer_rejected, .name = "DANE_NO_MATCH", .rationale = "TLSA proof mismatch" },
    .{ .code = c.X509_V_ERR_EE_KEY_TOO_SMALL, .class = .peer_rejected, .name = "EE_KEY_TOO_SMALL", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_CA_KEY_TOO_SMALL, .class = .peer_rejected, .name = "CA_KEY_TOO_SMALL", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_CA_MD_TOO_WEAK, .class = .peer_rejected, .name = "CA_MD_TOO_WEAK", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_INVALID_CALL, .class = .inconclusive, .name = "INVALID_CALL", .rationale = local_internal },
    .{ .code = c.X509_V_ERR_STORE_LOOKUP, .class = .inconclusive, .name = "STORE_LOOKUP", .rationale = local_internal },
    .{ .code = c.X509_V_ERR_NO_VALID_SCTS, .class = .peer_rejected, .name = "NO_VALID_SCTS", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_PROXY_SUBJECT_NAME_VIOLATION, .class = .peer_rejected, .name = "PROXY_SUBJECT_NAME_VIOLATION", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_OCSP_VERIFY_NEEDED, .class = .inconclusive, .name = "OCSP_VERIFY_NEEDED", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_OCSP_VERIFY_FAILED, .class = .inconclusive, .name = "OCSP_VERIFY_FAILED", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_OCSP_CERT_UNKNOWN, .class = .inconclusive, .name = "OCSP_CERT_UNKNOWN", .rationale = revocation_input },
    .{ .code = c.X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM, .class = .peer_rejected, .name = "UNSUPPORTED_SIGNATURE_ALGORITHM", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH, .class = .peer_rejected, .name = "SIGNATURE_ALGORITHM_MISMATCH", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY, .class = .peer_rejected, .name = "SIGNATURE_ALGORITHM_INCONSISTENCY", .rationale = peer_chain },
    .{ .code = c.X509_V_ERR_INVALID_CA, .class = .peer_rejected, .name = "INVALID_CA", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_PATHLEN_INVALID_FOR_NON_CA, .class = .peer_rejected, .name = "PATHLEN_INVALID_FOR_NON_CA", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_PATHLEN_WITHOUT_KU_KEY_CERT_SIGN, .class = .peer_rejected, .name = "PATHLEN_WITHOUT_KU_KEY_CERT_SIGN", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_KU_KEY_CERT_SIGN_INVALID_FOR_NON_CA, .class = .peer_rejected, .name = "KU_KEY_CERT_SIGN_INVALID_FOR_NON_CA", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_ISSUER_NAME_EMPTY, .class = .peer_rejected, .name = "ISSUER_NAME_EMPTY", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_SUBJECT_NAME_EMPTY, .class = .peer_rejected, .name = "SUBJECT_NAME_EMPTY", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_MISSING_AUTHORITY_KEY_IDENTIFIER, .class = .peer_rejected, .name = "MISSING_AUTHORITY_KEY_IDENTIFIER", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_MISSING_SUBJECT_KEY_IDENTIFIER, .class = .peer_rejected, .name = "MISSING_SUBJECT_KEY_IDENTIFIER", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_EMPTY_SUBJECT_ALT_NAME, .class = .peer_rejected, .name = "EMPTY_SUBJECT_ALT_NAME", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_EMPTY_SUBJECT_SAN_NOT_CRITICAL, .class = .peer_rejected, .name = "EMPTY_SUBJECT_SAN_NOT_CRITICAL", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_CA_BCONS_NOT_CRITICAL, .class = .peer_rejected, .name = "CA_BCONS_NOT_CRITICAL", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_AUTHORITY_KEY_IDENTIFIER_CRITICAL, .class = .peer_rejected, .name = "AUTHORITY_KEY_IDENTIFIER_CRITICAL", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_SUBJECT_KEY_IDENTIFIER_CRITICAL, .class = .peer_rejected, .name = "SUBJECT_KEY_IDENTIFIER_CRITICAL", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_CA_CERT_MISSING_KEY_USAGE, .class = .peer_rejected, .name = "CA_CERT_MISSING_KEY_USAGE", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_EXTENSIONS_REQUIRE_VERSION_3, .class = .peer_rejected, .name = "EXTENSIONS_REQUIRE_VERSION_3", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_EC_KEY_EXPLICIT_PARAMS, .class = .peer_rejected, .name = "EC_KEY_EXPLICIT_PARAMS", .rationale = peer_policy },
    .{ .code = c.X509_V_ERR_RPK_UNTRUSTED, .class = .inconclusive, .name = "RPK_UNTRUSTED", .rationale = "OpenSSL uses this when no raw-public-key trust input or DANE state was configured" },
    .{ .code = x509_v_err_ocsp_resp_invalid, .class = .inconclusive, .name = "OCSP_RESP_INVALID", .rationale = revocation_input },
    .{ .code = x509_v_err_ocsp_signature_failure, .class = .inconclusive, .name = "OCSP_SIGNATURE_FAILURE", .rationale = revocation_input },
    .{ .code = x509_v_err_ocsp_not_yet_valid, .class = .inconclusive, .name = "OCSP_NOT_YET_VALID", .rationale = revocation_input },
    .{ .code = x509_v_err_ocsp_has_expired, .class = .inconclusive, .name = "OCSP_HAS_EXPIRED", .rationale = revocation_input },
    .{ .code = x509_v_err_ocsp_no_response, .class = .inconclusive, .name = "OCSP_NO_RESPONSE", .rationale = revocation_input },
    .{ .code = x509_v_err_crl_verify_failed, .class = .inconclusive, .name = "CRL_VERIFY_FAILED", .rationale = revocation_input },
    .{ .code = x509_v_err_empty_authority_key_identifier, .class = .peer_rejected, .name = "EMPTY_AUTHORITY_KEY_IDENTIFIER", .rationale = peer_policy },
    .{ .code = x509_v_err_akid_issuer_serial_not_paired, .class = .peer_rejected, .name = "AKID_ISSUER_SERIAL_NOT_PAIRED", .rationale = peer_policy },
    .{ .code = x509_v_err_duplicate_extension, .class = .peer_rejected, .name = "DUPLICATE_EXTENSION", .rationale = peer_policy },
};

pub const max_known_code = blk: {
    var max: u16 = 0;
    for (entries) |entry| {
        if (entry.code > max) max = entry.code;
    }
    break :blk max;
};

const classification_table = blk: {
    var table: [max_known_code + 1]Class = undefined;
    for (&table) |*slot| slot.* = .inconclusive;
    table[0] = .not_rejected;

    var seen = [_]bool{false} ** (max_known_code + 1);
    for (entries) |entry| {
        if (entry.code == 0) @compileError("X509_V_OK must not be a table entry");
        if (seen[entry.code]) @compileError("duplicate X509_V_ERR classifier entry");
        seen[entry.code] = true;
        table[entry.code] = entry.class;
    }
    for (1..max_known_code + 1) |code| {
        if (!seen[code]) @compileError("missing X509_V_ERR classifier entry");
    }
    break :blk table;
};

/// Classify one raw `SSL_get_verify_result` value. Unknown, negative, and
/// out-of-range values are inconclusive rather than peer evidence.
pub fn classify(raw: c_long) Class {
    if (raw == c.X509_V_OK) return .not_rejected;
    if (raw < 0 or raw > max_known_code) return .inconclusive;
    return classification_table[@intCast(raw)];
}

pub fn entryForCode(code: u16) ?Entry {
    for (entries) |entry| {
        if (entry.code == code) return entry;
    }
    return null;
}

pub fn entryForResult(raw: c_long) ?Entry {
    if (raw <= 0 or raw > max_known_code) return null;
    return entryForCode(@intCast(raw));
}

test "classifier covers every contiguous OpenSSL code through 104" {
    try std.testing.expectEqual(@as(u16, 104), max_known_code);
    for (1..max_known_code + 1) |code| {
        try std.testing.expect(entryForCode(@intCast(code)) != null);
    }
    try std.testing.expectEqual(Class.not_rejected, classify(0));
    try std.testing.expectEqual(Class.inconclusive, classify(-1));
    try std.testing.expectEqual(Class.inconclusive, classify(max_known_code + 1));
}

test "classifier representatives separate peer proof failure from local state" {
    try std.testing.expectEqual(Class.peer_rejected, classify(c.X509_V_ERR_DANE_NO_MATCH));
    try std.testing.expectEqual(Class.peer_rejected, classify(c.X509_V_ERR_CERT_HAS_EXPIRED));
    try std.testing.expectEqual(Class.peer_rejected, classify(c.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY));
    try std.testing.expectEqual(Class.peer_rejected, classify(c.X509_V_ERR_HOSTNAME_MISMATCH));

    try std.testing.expectEqual(Class.inconclusive, classify(c.X509_V_ERR_UNSPECIFIED));
    try std.testing.expectEqual(Class.inconclusive, classify(c.X509_V_ERR_OUT_OF_MEM));
    try std.testing.expectEqual(Class.inconclusive, classify(c.X509_V_ERR_UNABLE_TO_GET_CRL));
    try std.testing.expectEqual(Class.inconclusive, classify(c.X509_V_ERR_INVALID_CALL));
    try std.testing.expectEqual(Class.inconclusive, classify(c.X509_V_ERR_STORE_LOOKUP));
    try std.testing.expectEqual(Class.inconclusive, classify(c.X509_V_ERR_OCSP_VERIFY_FAILED));
}
