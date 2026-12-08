package ch.admin.bj.swiyu.swiyu_test_wallet.config;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.ToString;

import java.net.URI;
import java.security.PrivateKey;

import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.DidLogUtil.createDidLog;
import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.DidLogUtil.getDidFromDidLog;
import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil.createJWKFromKeyPair;
import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil.generateEC256KeyPair;

@Getter
@ToString(of = {"did", "kid", "issuerClaim"})
public class MockAttestationAuthority {

    private final String did;
    private final String didLog;
    private final String kid;
    private final String issuerClaim;
    @Getter(AccessLevel.NONE)
    private final JWK signingKey;

    public MockAttestationAuthority(final URI identifierRegistryUrl) {
        this(identifierRegistryUrl, createJWKFromKeyPair(generateEC256KeyPair()));
    }

    public static MockAttestationAuthority withEd25519SigningKey(final URI identifierRegistryUrl,
                                                                 final OctetKeyPair signingKey) {
        return new MockAttestationAuthority(identifierRegistryUrl, signingKey);
    }

    private MockAttestationAuthority(final URI identifierRegistryUrl, final JWK signingKey) {
        final JWK authenticationKey = createJWKFromKeyPair(generateEC256KeyPair());
        this.didLog = createDidLog(authenticationKey, signingKey, identifierRegistryUrl);
        this.did = getDidFromDidLog(didLog);
        this.kid = did + "#assert-key-01";
        this.issuerClaim = did;
        this.signingKey = signingKey;
    }

    private MockAttestationAuthority(
            final String did,
            final String didLog,
            final String kid,
            final String issuerClaim,
            final JWK signingKey) {
        this.did = did;
        this.didLog = didLog;
        this.kid = kid;
        this.issuerClaim = issuerClaim;
        this.signingKey = signingKey;
    }

    public JWK getSigningPublicJwk() {
        return signingKey.toPublicJWK();
    }

    /** Supplies the EC private key used by the wallet's default attestation fixture. */
    public PrivateKey getSigningPrivateKey() {
        try {
            return signingKey.toECKey().toECPrivateKey();
        } catch (JOSEException e) {
            throw new IllegalStateException("Cannot read the EC attestation signing key", e);
        }
    }

    public MockAttestationAuthority withIssuerClaim(final String issuerClaim) {
        return new MockAttestationAuthority(
                this.did,
                this.didLog,
                this.kid,
                issuerClaim,
                this.signingKey
        );
    }

    public MockAttestationAuthority withMismatchedSigningKey() {
        return new MockAttestationAuthority(
                this.did,
                this.didLog,
                this.kid,
                this.issuerClaim,
                createJWKFromKeyPair(generateEC256KeyPair())
        );
    }
}
