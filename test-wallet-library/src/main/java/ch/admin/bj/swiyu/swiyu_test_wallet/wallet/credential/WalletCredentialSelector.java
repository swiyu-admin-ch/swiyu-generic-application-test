package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential;

import ch.admin.bj.swiyu.gen.verifier.model.DcqlClaimDto;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.VerifiedVerificationRequest;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Credential selection for a Swiss online, single SD-JWT VC request, independent of verifier acceptance. */
public final class WalletCredentialSelector {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private WalletCredentialSelector() { }

    public static String createPresentation(VerifiedVerificationRequest request, List<HeldCredential> inventory) {
        final var credentialQuery = singleCredentialQuery(request.dcqlQuery());
        String rejection = "No held credential satisfies the requested type, authority and claims";
        for (final var credential : inventory) {
            if (matchesCredential(credential, credentialQuery)) {
                final var mismatch = credential.algorithmMismatch(request.request());
                if (mismatch.isPresent()) {
                    rejection = mismatch.get();
                    continue;
                }
                final var matching = resolveRequestedClaims(credential, credentialQuery);
                if (matching.isPresent()) {
                    return credential.present(request.request().getClientId(), request.request().getNonce(), matching.get());
                }
            }
        }
        throw new IllegalStateException(rejection);
    }

    private static JsonNode singleCredentialQuery(JsonNode query) {
        final var credentials = query.path("credentials");
        if (!credentials.isArray() || credentials.size() != 1 || !query.path("credential_sets").isEmpty()) {
            throw new IllegalArgumentException("Wallet selection supports one direct DCQL credential query");
        }
        final var credentialQuery = credentials.get(0);
        if (!"dc+sd-jwt".equals(credentialQuery.path("format").asString())
                || credentialQuery.path("multiple").asBoolean()
                || credentialQuery.path("id").asString().isBlank()) {
            throw new IllegalArgumentException("Wallet selection requires one SD-JWT VC");
        }
        return credentialQuery;
    }

    private static boolean matchesCredential(HeldCredential credential, JsonNode query) {
        try {
            final var signed = SignedJWT.parse(credential.sdJwt().split("~", 2)[0]);
            final var claims = signed.getJWTClaimsSet();
            final var vct = claims.getStringClaim("vct");
            if (signed.getHeader().getType() == null || !"dc+sd-jwt".equals(signed.getHeader().getType().getType())
                    || !contains(query.path("meta").path("vct_values"), vct) || !isCurrentlyUsable(claims)) {
                return false;
            }
            return matchesTrustedAuthority(query.path("trusted_authorities"), signed.getHeader().getKeyID());
        } catch (ParseException e) {
            throw new IllegalStateException("Cannot interpret held credential", e);
        }
    }

    private static boolean isCurrentlyUsable(JWTClaimsSet claims) {
        final var now = Instant.now();
        return (claims.getNotBeforeTime() == null || !claims.getNotBeforeTime().toInstant().isAfter(now))
                && (claims.getExpirationTime() == null || claims.getExpirationTime().toInstant().isAfter(now));
    }

    // Swiss verification profile §6.1.1 and Swiss anchor: the issuer identity is the DID of the absolute kid.
    private static boolean matchesTrustedAuthority(JsonNode authorities, String keyId) {
        if (authorities.isMissingNode()) {
            return true;
        }
        if (keyId == null || !keyId.startsWith("did:") || keyId.indexOf('#') <= 4) {
            return false;
        }
        final String did = keyId.substring(0, keyId.indexOf('#'));
        for (final var authority : authorities) {
            if ("did".equals(authority.path("type").asString()) && contains(authority.path("values"), did)) {
                return true;
            }
        }
        return false;
    }

    private static boolean contains(JsonNode values, String expected) {
        if (expected != null && values.isArray()) {
            for (final var value : values) {
                if (value.isString() && expected.equals(value.asString())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static Optional<List<DcqlClaimDto>> resolveRequestedClaims(HeldCredential credential, JsonNode query) {
        final var claims = readClaims(query.path("claims"));
        final var claimSets = query.path("claim_sets");
        if (claimSets.isMissingNode()) {
            return DisclosureSelector.matchingClaims(credential.sdJwt(), claims);
        }
        // OID4VP §6.4.1: prefer the first combination that can actually be satisfied.
        for (final var option : claimSets) {
            final var selected = claimSetOption(claims, option);
            final var match = DisclosureSelector.matchingClaims(credential.sdJwt(), selected);
            if (!selected.isEmpty() && match.isPresent()) {
                return match;
            }
        }
        return Optional.empty();
    }

    private static List<DcqlClaimDto> readClaims(JsonNode claimsNode) {
        final List<DcqlClaimDto> claims = new ArrayList<>();
        for (final var claim : claimsNode) {
            final var dto = MAPPER.treeToValue(claim, DcqlClaimDto.class);
            if (dto.getPath() == null || dto.getPath().isEmpty()) {
                throw new IllegalArgumentException("A DCQL claim requires a non-empty path");
            }
            claims.add(dto);
        }
        return claims;
    }

    private static List<DcqlClaimDto> claimSetOption(List<DcqlClaimDto> claims, JsonNode option) {
        final List<DcqlClaimDto> selected = new ArrayList<>();
        for (final var id : option) {
            selected.add(requireClaim(claims, id.asString()));
        }
        return selected;
    }
    private static DcqlClaimDto requireClaim(List<DcqlClaimDto> claims, String id) {
        return claims.stream().filter(c -> id.equals(c.getId())).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Claim set refers to an unknown claim"));
    }
}
