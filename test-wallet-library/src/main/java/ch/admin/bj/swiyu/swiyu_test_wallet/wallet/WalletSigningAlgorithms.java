package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.SdJwtCredential;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Each JWS has its own advertisement. A compatible signing key alone does not establish compatibility. */
public final class WalletSigningAlgorithms {
    private static final String CREDENTIAL = "credential_signing_alg_values_supported";
    private static final String PROOF = "proof_signing_alg_values_supported";
    private static final String DPOP = "dpop_signing_alg_values_supported";

    private WalletSigningAlgorithms() { }

    // OID4VCI §12.2.4 and A.3.2. The list is optional, but cannot be empty if present.
    static void checkCredential(JsonNode configuration, JWSAlgorithm actual) {
        if (configuration.has(CREDENTIAL)) {
            require(CREDENTIAL, algorithms(configuration, CREDENTIAL), actual);
        }
    }

    // OID4VCI F.1 applies the JWT proof list to the proof and any accompanying key attestation.
    static void checkProofs(JsonNode configuration, List<String> proofs) {
        final var supported = algorithms(configuration.path("proof_types_supported").path("jwt"), PROOF);
        for (final var proof : proofs) {
            final var header = JwtSupport.parse(proof).getHeader();
            require(PROOF, supported, header.getAlgorithm());
            checkTrustChain(header, supported);
            if (header.getCustomParam("key_attestation") instanceof String attestation) {
                final var attestationHeader = JwtSupport.parse(attestation).getHeader();
                require("key_attestation " + PROOF, supported, attestationHeader.getAlgorithm());
                checkTrustChain(attestationHeader, supported);
            }
        }
    }

    private static void checkTrustChain(JWSHeader header, List<String> supported) {
        if (header.getCustomParam("trust_chain") instanceof List<?> chain) {
            for (final var statement : chain) {
                require("trust_chain " + PROOF, supported, JwtSupport.parse((String) statement).getHeader().getAlgorithm());
            }
        }
    }

    // Swiss issuance §5.1 defaults an omitted OAuth DPoP advertisement to the profile's ES256.
    static String checkDpop(WalletEntry entry, String proof) {
        final var metadata = entry.getIssuerWellKnownConfiguration();
        if (metadata == null) {
            throw new IllegalStateException("Missing Authorization Server metadata for DPoP");
        }
        final var raw = entry.getIssuerWellKnownConfigurationRaw();
        final var advertised = raw != null && raw.has(DPOP) ? algorithms(raw, DPOP)
                : metadata.getDpopSigningAlgValuesSupported();
        final var actual = JwtSupport.parse(proof).getHeader().getAlgorithm();
        require(DPOP, advertised == null ? List.of(JWSAlgorithm.ES256.getName()) : advertised, actual);
        return proof;
    }

    /** OID4VP B.3.4 applies separate Verifier constraints to the SD-JWT and the KB-JWT. */
    public static Optional<String> presentationMismatch(
            RequestObject request, JWSAlgorithm issuerAlg, JWSAlgorithm holderAlg) {
        final var metadata = request.getClientMetadata();
        if (metadata == null || metadata.getVpFormatsSupported() == null) {
            return Optional.empty();
        }
        final var format = metadata.getVpFormatsSupported().getDcPlusSdJwt();
        if (format == null) {
            return Optional.of("Verifier vp_formats_supported does not include dc+sd-jwt");
        }
        final var issuerAlgorithms = format.getSdJwtAlgValues();
        if (issuerAlgorithms != null && !issuerAlgorithms.contains(issuerAlg.getName())) {
            return Optional.of("SD-JWT alg " + issuerAlg + " is not advertised in sd-jwt_alg_values " + issuerAlgorithms);
        }
        final var bindingAlgorithms = format.getKbJwtAlgValues();
        if (holderAlg != null && bindingAlgorithms != null && !bindingAlgorithms.contains(holderAlg.getName())) {
            return Optional.of("KB-JWT alg " + holderAlg + " is not advertised in kb-jwt_alg_values " + bindingAlgorithms);
        }
        return Optional.empty();
    }

    /** A prebuilt presentation can have different signatures from the credential selected earlier. */
    static void checkPresentation(RequestObject request, String compact) {
        final var presentation = SdJwtCredential.parse(compact);
        final var issuerAlg = JwtSupport.parse(presentation.issuerSignedJwt()).getHeader().getAlgorithm();
        final var holderAlg = presentation.keyBindingJwt()
                .map(jwt -> JwtSupport.parse(jwt).getHeader().getAlgorithm())
                .orElse(null);
        presentationMismatch(request, issuerAlg, holderAlg).ifPresent(reason -> {
            throw new IllegalStateException(reason);
        });
    }

    // Validate the signed JSON before DTO conversion can turn null or a coerced value into an omission.
    static void checkVerifierMetadata(JsonNode metadata) {
        if (!metadata.has("vp_formats_supported")) {
            return;
        }
        final var formats = metadata.path("vp_formats_supported");
        if (!formats.isObject()) {
            throw new IllegalStateException("vp_formats_supported must be an object");
        }
        final var format = formats.path("dc+sd-jwt");
        for (final var field : List.of("sd-jwt_alg_values", "kb-jwt_alg_values")) {
            if (format.has(field)) {
                algorithms(format, field);
            }
        }
    }

    private static List<String> algorithms(JsonNode object, String field) {
        final var values = object.path(field);
        if (!values.isArray() || values.isEmpty()) {
            throw new IllegalStateException(field + " must be a non-empty array of algorithm names");
        }
        final List<String> algorithms = new ArrayList<>();
        for (final var value : values) {
            if (!value.isString() || value.asString().isBlank()) {
                throw new IllegalStateException(field + " must contain only non-empty algorithm names");
            }
            algorithms.add(value.asString());
        }
        return algorithms;
    }

    private static void require(String field, List<String> supported, JWSAlgorithm actual) {
        if (!supported.contains(actual.getName())) {
            throw new IllegalStateException("JWS alg " + actual + " is not advertised in " + field + " " + supported);
        }
    }
}
