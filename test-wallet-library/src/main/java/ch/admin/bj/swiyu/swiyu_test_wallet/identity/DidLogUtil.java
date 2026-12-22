package ch.admin.bj.swiyu.swiyu_test_wallet.identity;

import ch.admin.bj.swiyu.didtoolbox.VerificationMethodKeyProvider;
import ch.admin.bj.swiyu.didtoolbox.context.DidLogCreatorContext;
import ch.admin.bj.swiyu.didtoolbox.context.DidLogCreatorStrategyException;
import ch.admin.bj.swiyu.didtoolbox.model.DidLogMetaPeekerException;
import ch.admin.bj.swiyu.didtoolbox.model.DidMethodEnum;
import ch.admin.bj.swiyu.didtoolbox.model.VerificationMethod;
import ch.admin.bj.swiyu.didtoolbox.model.VerificationMethodException;
import ch.admin.bj.swiyu.didtoolbox.model.WebVerifiableHistoryDidLogMetaPeeker;
import ch.admin.bj.swiyu.didtoolbox.vc_data_integrity.EdDsaJcs2022VcDataIntegrityCryptographicSuite;
import ch.admin.bj.swiyu.didtoolbox.vc_data_integrity.VcDataIntegrityCryptographicSuiteException;
import ch.admin.eid.did_sidekicks.DidSidekicksException;
import ch.admin.eid.did_sidekicks.JcsSha256Hasher;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.nimbusds.jose.jwk.JWK;
import lombok.experimental.UtilityClass;

import java.net.MalformedURLException;
import java.net.URI;
import java.security.interfaces.ECPublicKey;
import java.time.ZonedDateTime;
import java.util.Set;

@UtilityClass
public class DidLogUtil {

    public static String createDidLog(ECPublicKey authenticationKey, ECPublicKey assertionMethodKey, URI identifierRegistryUrl) {
        return createDidLogWithVerificationMethods(
                VerificationMethod.of("auth-key-01", authenticationKey),
                VerificationMethod.of("assert-key-01", assertionMethodKey),
                identifierRegistryUrl
        );
    }

    public static String createDidLog(JWK authenticationKey, JWK assertionMethodKey, URI identifierRegistryUrl) {
        try {
            return createDidLogWithVerificationMethods(
                    VerificationMethod.of("auth-key-01", authenticationKey.toPublicJWK().toJSONString()),
                    VerificationMethod.of("assert-key-01", assertionMethodKey.toPublicJWK().toJSONString()),
                    identifierRegistryUrl
            );
        } catch (VerificationMethodException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Creates a valid {@code did:webvh} log whose DID document advertises the supplied cache TTL in the initial
     * log entry's {@code parameters.ttl}.
     *
     * <p>The did:webvh specification defines {@code ttl} in seconds; {@code 0} means the DID should not be cached.</p>
     */
    public static String createDidLog(JWK authenticationKey, JWK assertionMethodKey, URI identifierRegistryUrl,
                                      int ttlSeconds) {
        if (ttlSeconds < 0) {
            throw new IllegalArgumentException("ttlSeconds must not be negative");
        }
        try {
            return createDidLogWithTtl(
                    VerificationMethod.of("auth-key-01", authenticationKey.toPublicJWK().toJSONString()),
                    VerificationMethod.of("assert-key-01", assertionMethodKey.toPublicJWK().toJSONString()),
                    identifierRegistryUrl,
                    ttlSeconds
            );
        } catch (VerificationMethodException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String createDidLogWithVerificationMethods(
            VerificationMethod authenticationMethod,
            VerificationMethod assertionMethod,
            URI identifierRegistryUrl) {
        return createDidLogWithVerificationMethods(
                new EdDsaJcs2022VcDataIntegrityCryptographicSuite(),
                authenticationMethod,
                assertionMethod,
                identifierRegistryUrl
        );
    }

    private static String createDidLogWithVerificationMethods(
            EdDsaJcs2022VcDataIntegrityCryptographicSuite suite,
            VerificationMethod authenticationMethod,
            VerificationMethod assertionMethod,
            URI identifierRegistryUrl) {
        try {
            return DidLogCreatorContext.builder(DidMethodEnum.WEBVH_1_0, suite)
                    .authentications(Set.of(authenticationMethod))
                    .assertionMethods(Set.of(assertionMethod))
                    .build()
                    .create(identifierRegistryUrl.toURL());
        } catch (DidLogCreatorStrategyException | MalformedURLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String createDidLogWithTtl(
            VerificationMethod authenticationMethod,
            VerificationMethod assertionMethod,
            URI identifierRegistryUrl,
            int ttlSeconds) {
        // The template publishes the suite's did:key as updateKeys, so the proof must be signed by the same suite.
        var suite = new EdDsaJcs2022VcDataIntegrityCryptographicSuite();

        try {
            var template = createDidLogWithVerificationMethods(
                    suite,
                    authenticationMethod,
                    assertionMethod,
                    identifierRegistryUrl
            );
            var templateEntry = JsonParser.parseString(template).getAsJsonObject();
            var oldScid = templateEntry.getAsJsonObject("parameters").get("scid").getAsString();
            var oldDid = templateEntry.getAsJsonObject("state").get("id").getAsString();
            var placeholderDid = oldDid.replace("did:webvh:" + oldScid + ":", "did:webvh:{SCID}:");
            var placeholderState = JsonParser.parseString(
                    templateEntry.getAsJsonObject("state").toString().replace(oldDid, placeholderDid)
            ).getAsJsonObject();

            var parameters = templateEntry.getAsJsonObject("parameters").deepCopy();
            parameters.addProperty("scid", "{SCID}");
            parameters.addProperty("ttl", ttlSeconds);

            var entryWithoutScid = new JsonObject();
            entryWithoutScid.addProperty("versionId", "{SCID}");
            entryWithoutScid.addProperty("versionTime", templateEntry.get("versionTime").getAsString());
            entryWithoutScid.add("parameters", parameters);
            entryWithoutScid.add("state", placeholderState);

            var scid = multihash(entryWithoutScid);
            var entryWithScid = JsonParser.parseString(
                    entryWithoutScid.toString().replace("{SCID}", scid)
            ).getAsJsonObject();
            var entryHash = multihash(entryWithScid);

            var entryToSign = new JsonObject();
            entryToSign.addProperty("versionId", "1-" + entryHash);
            entryToSign.addProperty("versionTime", entryWithScid.get("versionTime").getAsString());
            entryToSign.add("parameters", entryWithScid.get("parameters"));
            entryToSign.add("state", entryWithScid.get("state"));

            return suite.addProof(
                    entryToSign.toString(),
                    null,
                    VerificationMethodKeyProvider.PROOF_PURPOSE_ASSERTION_METHOD,
                    ZonedDateTime.now()
            );
        } catch (VcDataIntegrityCryptographicSuiteException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String multihash(final JsonObject entry) {
        try (var hasher = JcsSha256Hasher.Companion.build()) {
            return hasher.base58btcEncodeMultihash(entry.toString());
        } catch (DidSidekicksException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String getDidFromDidLog(String didLog) {
        try {
            return WebVerifiableHistoryDidLogMetaPeeker.peek(didLog).getDidDoc().getId();
        } catch (DidLogMetaPeekerException e) {
            throw new IllegalStateException(e);
        }
    }
}
