package ch.admin.bj.swiyu.swiyu_test_wallet.test_support.hsm;

import ch.admin.bj.swiyu.swiyu_test_wallet.config.HSMConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil;
import com.nimbusds.jose.jwk.JWK;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.images.builder.Transferable;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/**
 * Owns a test key pair and its certificate on an already running SoftHSM token.
 * Only the public key and certificate leave the token. The certificate is signed in SoftHSM for provisioning;
 * this fixture does not expose a signer for application artifacts.
 * The container must expose the standard test token and its {@code HSM_USER_PIN} environment variable.
 * Close the fixture after the component using its key has stopped; the shared container is not owned here.
 */
public final class NativeSoftHsmKey implements AutoCloseable {

    public enum Algorithm {
        ES256("EC:prime256v1", new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)),
        ED25519("EC:edwards25519", new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519));

        private final String keyType;
        private final AlgorithmIdentifier certificateAlgorithm;

        Algorithm(final String keyType, final AlgorithmIdentifier certificateAlgorithm) {
            this.keyType = keyType;
            this.certificateAlgorithm = certificateAlgorithm;
        }
    }

    private static final String TOKEN_LABEL = "issuer-token";
    private static final String PUBLIC_KEY_PEM_HEADER = "-----BEGIN PUBLIC KEY-----";

    private final GenericContainer<?> container;
    private final String tokenUser;
    private final String keyAlias = UUID.randomUUID().toString().replace("-", "");
    private final String filePrefix = "/tmp/swiyu-native-hsm-" + keyAlias;
    private final List<String> tokenObjects = new ArrayList<>();
    private X509Certificate storedCertificate;
    private boolean temporaryFilesPresent;

    private NativeSoftHsmKey(final GenericContainer<?> container, final String tokenUser) {
        this.container = container;
        this.tokenUser = tokenUser;
    }

    /**
     * Provisions a non-exportable signing key and matching X.509 certificate under one unique PKCS#11 id.
     * Use the consuming component's UID: SoftHSM creates owner-only files in the shared token volume.
     */
    @SuppressWarnings("PMD.AvoidCatchingGenericException") // Clean up partially provisioned objects on container errors too.
    public static NativeSoftHsmKey provision(final GenericContainer<?> container, final Algorithm algorithm,
                                            final String tokenUser)
            throws IOException, GeneralSecurityException, InterruptedException {
        final var key = new NativeSoftHsmKey(container, tokenUser);
        try {
            key.provisionKeyAndCertificate(algorithm);
            key.removeTemporaryFiles();
            return key;
        } catch (IOException | GeneralSecurityException | InterruptedException | RuntimeException failure) {
            try {
                key.close();
            } catch (IOException | InterruptedException | RuntimeException cleanupFailure) {
                failure.addSuppressed(cleanupFailure);
            }
            throw failure;
        }
    }

    /** The key label and certificate label match, so the consumer can select the token entry by this alias. */
    public String alias() {
        return keyAlias;
    }

    public X509Certificate certificate() {
        return storedCertificate;
    }

    public JWK publicJwk() {
        return KeyUtil.createPublicJwk(storedCertificate.getPublicKey());
    }

    private void provisionKeyAndCertificate(final Algorithm algorithm)
            throws IOException, GeneralSecurityException, InterruptedException {
        final String generatedKeyPair = execute(
                "--keypairgen", "--key-type", algorithm.keyType, "--usage-sign", "--label", keyAlias);
        tokenObjects.add("privkey");
        tokenObjects.add("pubkey");
        if (!generatedKeyPair.contains("never extractable")) {
            throw new GeneralSecurityException("Expected a private key generated as non-exportable in SoftHSM");
        }

        temporaryFilesPresent = true;
        execute("--read-object", "--type", "pubkey", "--output-file", filePrefix + ".pub");
        final var publicKeyInfo = decodePublicKey(readFile(".pub"));
        final byte[] certificateBytes = createCertificate(algorithm, publicKeyInfo);
        container.copyFileToContainer(Transferable.of(certificateBytes), filePrefix + ".crt");
        execute("--write-object", filePrefix + ".crt", "--type", "cert", "--label", keyAlias);
        tokenObjects.addFirst("cert");

        execute("--read-object", "--type", "cert", "--output-file", filePrefix + ".stored.crt");
        storedCertificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(readFile(".stored.crt")));
    }

    private byte[] createCertificate(final Algorithm algorithm, final SubjectPublicKeyInfo publicKeyInfo)
            throws IOException, GeneralSecurityException, InterruptedException {
        final var subject = new X500Name("CN=" + keyAlias);
        final Instant now = Instant.now();
        final var generator = new V3TBSCertificateGenerator();
        generator.setSerialNumber(new ASN1Integer(new BigInteger(keyAlias, 16)));
        generator.setSignature(algorithm.certificateAlgorithm);
        generator.setIssuer(subject);
        generator.setSubject(subject);
        generator.setStartDate(new Time(Date.from(now.minusSeconds(60))));
        generator.setEndDate(new Time(Date.from(now.plus(1, ChronoUnit.DAYS))));
        generator.setSubjectPublicKeyInfo(publicKeyInfo);
        final var tbs = generator.generateTBSCertificate();
        final byte[] signature = signCertificateBody(algorithm, tbs.getEncoded());
        return new Certificate(tbs, algorithm.certificateAlgorithm, new DERBitString(signature)).getEncoded();
    }

    private byte[] signCertificateBody(final Algorithm algorithm, final byte[] body)
            throws IOException, GeneralSecurityException, InterruptedException {
        final String inputFile = filePrefix + ".tbs";
        final String outputFile = filePrefix + ".sig";
        if (algorithm == Algorithm.ES256) {
            // CKM_ECDSA signs the digest; X.509 needs a DER sequence rather than raw r||s.
            final byte[] digest = MessageDigest.getInstance("SHA-256").digest(body);
            container.copyFileToContainer(Transferable.of(digest), inputFile);
            execute("--sign", "--mechanism", "ECDSA", "--signature-format", "openssl",
                    "--input-file", inputFile, "--output-file", outputFile);
        } else {
            container.copyFileToContainer(Transferable.of(body), inputFile);
            execute("--sign", "--mechanism", "EDDSA", "--input-file", inputFile, "--output-file", outputFile);
        }
        return readFile(".sig");
    }

    private byte[] readFile(final String suffix) throws IOException {
        return container.copyFileFromContainer(filePrefix + suffix, InputStream::readAllBytes);
    }

    private static SubjectPublicKeyInfo decodePublicKey(final byte[] exported) {
        // The bundled native tool serializes EC public keys as DER and Ed25519 public keys as PEM.
        final String text = new String(exported, StandardCharsets.US_ASCII);
        return SubjectPublicKeyInfo.getInstance(text.startsWith(PUBLIC_KEY_PEM_HEADER)
                ? Base64.getMimeDecoder().decode(text.replace(PUBLIC_KEY_PEM_HEADER, "")
                        .replace("-----END PUBLIC KEY-----", ""))
                : exported);
    }

    private String execute(final String... operation) throws IOException, InterruptedException {
        final var args = new ArrayList<>(List.of("/usr/local/bin/pkcs11-tool", "--module", HSMConfig.LIB_PATH,
                "--token-label", TOKEN_LABEL, "--login", "--pin", "env:HSM_USER_PIN", "--id", keyAlias));
        args.addAll(List.of(operation));
        final var result = container.execInContainerWithUser(tokenUser, args.toArray(String[]::new));
        if (result.getExitCode() != 0) {
            throw new IOException("SoftHSM %s failed (exit %d): %s"
                    .formatted(operation[0], result.getExitCode(), result.getStderr().strip()));
        }
        return result.getStdout();
    }

    private void removeTemporaryFiles() throws IOException, InterruptedException {
        if (!temporaryFilesPresent) {
            return;
        }
        final var result = container.execInContainer("rm", "-f", filePrefix + ".pub", filePrefix + ".tbs",
                filePrefix + ".sig", filePrefix + ".crt", filePrefix + ".stored.crt");
        if (result.getExitCode() != 0) {
            throw new IOException("Could not remove temporary test files for SoftHSM key " + keyAlias);
        }
        temporaryFilesPresent = false;
    }

    @Override
    public void close() throws IOException, InterruptedException {
        IOException failure = null;
        final var objects = tokenObjects.iterator();
        while (objects.hasNext()) {
            final String type = objects.next();
            try {
                execute("--delete-object", "--type", type);
                objects.remove();
            } catch (IOException e) {
                failure = accumulate(failure, e);
            }
        }
        try {
            removeTemporaryFiles();
        } catch (IOException e) {
            failure = accumulate(failure, e);
        }
        if (failure != null) {
            throw failure;
        }
    }

    private static IOException accumulate(final IOException first, final IOException next) {
        if (first == null) {
            return next;
        }
        first.addSuppressed(next);
        return first;
    }
}
