package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto;

import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.DpopProof;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import lombok.experimental.UtilityClass;

import java.security.KeyPair;
import java.util.UUID;

/** Conformant DPoP proofs for the requests the Wallet sends. For a deliberate deviation use {@link DpopProof}. */
@UtilityClass
public class DPoPSupport {

    public static JWK generateKey(JWSAlgorithm algorithm) {
        final var keyId = "holder-dpop-key-" + UUID.randomUUID();
        try {
            if (JWSAlgorithm.ES256.equals(algorithm)) {
                return new ECKeyGenerator(Curve.P_256).keyID(keyId).keyUse(KeyUse.SIGNATURE).algorithm(algorithm).generate();
            }
            if (JWSAlgorithm.Ed25519.equals(algorithm)) {
                return new OctetKeyPairGenerator(Curve.Ed25519).keyID(keyId).keyUse(KeyUse.SIGNATURE).algorithm(algorithm).generate();
            }
            throw new IllegalArgumentException("Unsupported Wallet DPoP algorithm " + algorithm);
        } catch (JOSEException e) {
            throw new IllegalStateException("Cannot generate the Wallet DPoP key", e);
        }
    }

    public static String createDpopProofForToken(
            String uri,
            String nonce,
            KeyPair dpopKeyPair,
            ECKey dpopPublicJwk
    ) {
        return createDpopProofForToken(uri, nonce, dpopKeyPair, dpopPublicJwk, null);
    }

    public static String createDpopProofForToken(
            String uri,
            String nonce,
            KeyPair dpopKeyPair,
            ECKey dpopPublicJwk,
            String token
    ) {
        return DpopProof.forRequest("POST", uri)
                .nonce(nonce)
                .accessToken(token)
                .signedWith(dpopKeyPair, dpopPublicJwk)
                .build();
    }
}
