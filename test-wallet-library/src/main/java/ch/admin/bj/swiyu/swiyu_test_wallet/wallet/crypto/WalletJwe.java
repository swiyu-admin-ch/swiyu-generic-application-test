package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto;

import ch.admin.bj.swiyu.gen.verifier.model.JsonWebKey;
import ch.admin.bj.swiyu.gen.verifier.model.OpenidClientMetadataDto;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDHEncrypter;
import com.nimbusds.jose.jwk.ECKey;
import lombok.experimental.UtilityClass;

import java.util.List;

/**
 * Encrypts what the Wallet sends to a Verifier (the {@code direct_post.jwt} Authorization Response, OID4VP 1.0 §8.3.1).
 *
 * <p>The parameters are explicit and written from the specifications, not delegated to {@code swiyu-generic-java-lib}: the
 * Verifier decrypts with that library, so letting it also choose the parameters would hide a mismatch. Swiss verification
 * profile, Cryptography: ECDH-ES with a P-256 key and A256GCM; if zipping is possible, Deflate (DEF) is used. The Swiss VC
 * profile names A128GCM instead; the profiles disagree, see AGENTS.md.
 */
@UtilityClass
public class WalletJwe {

    public static final JWEAlgorithm ALGORITHM = JWEAlgorithm.ECDH_ES;
    public static final EncryptionMethod ENCRYPTION = EncryptionMethod.A256GCM;
    public static final CompressionAlgorithm COMPRESSION = CompressionAlgorithm.DEF;

    /** A normal encrypted response uses a compatible advertised key and content algorithm, OID4VP §8.3. */
    public static String encryptForVerifier(String payload, OpenidClientMetadataDto metadata) {
        final var key = metadata.getJwks().getKeys().stream()
                .filter(WalletJwe::isSupportedRecipient)
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("Verifier did not advertise a supported response encryption key"));
        return encrypt(payload, JWESupport.toECKey(key), selectContentEncryption(metadata.getEncryptedResponseEncValuesSupported()));
    }

    private static boolean isSupportedRecipient(JsonWebKey key) {
        return "EC".equals(key.getKty()) && "P-256".equals(key.getCrv())
                && ALGORITHM.getName().equals(key.getAlg())
                && (key.getUse() == null || "enc".equals(key.getUse()));
    }

    /**
     * Both advertised GCM alternatives are supported while the Swiss profile discrepancy is unresolved.
     * Do not infer that an unadvertised algorithm is accepted.
     */
    public static EncryptionMethod selectContentEncryption(List<String> advertised) {
        if (advertised != null) {
            if (advertised.contains(EncryptionMethod.A256GCM.getName())) {
                return EncryptionMethod.A256GCM;
            }
            if (advertised.contains(EncryptionMethod.A128GCM.getName())) {
                return EncryptionMethod.A128GCM;
            }
        }
        throw new IllegalStateException("Metadata does not advertise a supported content encryption algorithm");
    }

    public static String encrypt(final String payload, final ECKey recipientPublicKey) {
        return encrypt(payload, recipientPublicKey, ENCRYPTION);
    }

    private static String encrypt(final String payload, final ECKey recipientPublicKey, final EncryptionMethod method) {
        try {
            final JWEHeader header = new JWEHeader.Builder(ALGORITHM, method)
                    .compressionAlgorithm(COMPRESSION)
                    .keyID(recipientPublicKey.getKeyID())
                    .build();
            final JWEObject jwe = new JWEObject(header, new Payload(payload));
            jwe.encrypt(new ECDHEncrypter(recipientPublicKey));
            return jwe.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Cannot encrypt the payload for the recipient key", e);
        }
    }
}
