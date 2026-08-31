package eu.europa.esig.dss.token;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.spi.DSSSecurityProvider;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStore.PasswordProtection;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SignMLDSATest {

    static {
        DSSSecurityProvider.initSystemProviders();
    }

    private static final Logger LOG = LoggerFactory.getLogger(SignMLDSATest.class);

    @Test
    void testSignWithMlDsa44() throws Exception {
        PasswordProtection password = new PasswordProtection("test".toCharArray());
        try (Pkcs12SignatureToken signatureToken = createPkcs12Token(SignatureAlgorithm.ML_DSA_44, password)) {
            List<DSSPrivateKeyEntry> keys = signatureToken.getKeys();
            KSPrivateKeyEntry entry = (KSPrivateKeyEntry) keys.get(0);

            ToBeSigned toBeSigned = new ToBeSigned("Hello world".getBytes(StandardCharsets.UTF_8));

            SignatureValue signValue = signatureToken.sign(toBeSigned, SignatureAlgorithm.ML_DSA_44, entry);
            assertNotNull(signValue.getAlgorithm());
            LOG.info("Sig value : {}", Base64.getEncoder().encodeToString(signValue.getValue()));

            try {
                Signature sig = Signature.getInstance(
                        signValue.getAlgorithm().getJCEId(),
                        DSSSecurityProvider.getSecurityProviderName());
                sig.initVerify(entry.getCertificate().getPublicKey());
                sig.update(toBeSigned.getBytes());
                assertTrue(sig.verify(signValue.getValue()));
            } catch (GeneralSecurityException e) {
                Assertions.fail(e.getMessage());
            }
        }
    }

    @Test
    void testSignWithMlDsa65() throws Exception {
        PasswordProtection password = new PasswordProtection("test".toCharArray());
        try (Pkcs12SignatureToken signatureToken = createPkcs12Token(SignatureAlgorithm.ML_DSA_65, password)) {
            List<DSSPrivateKeyEntry> keys = signatureToken.getKeys();
            KSPrivateKeyEntry entry = (KSPrivateKeyEntry) keys.get(0);

            ToBeSigned toBeSigned = new ToBeSigned("Hello world".getBytes(StandardCharsets.UTF_8));

            SignatureValue signValue = signatureToken.sign(toBeSigned, SignatureAlgorithm.ML_DSA_65, entry);
            assertNotNull(signValue.getAlgorithm());
            LOG.info("Sig value : {}", Base64.getEncoder().encodeToString(signValue.getValue()));

            try {
                Signature sig = Signature.getInstance(
                        signValue.getAlgorithm().getJCEId(),
                        DSSSecurityProvider.getSecurityProviderName());
                sig.initVerify(entry.getCertificate().getPublicKey());
                sig.update(toBeSigned.getBytes());
                assertTrue(sig.verify(signValue.getValue()));
            } catch (GeneralSecurityException e) {
                Assertions.fail(e.getMessage());
            }
        }
    }

    @Test
    void testSignWithMlDsa87() throws Exception {
        PasswordProtection password = new PasswordProtection("test".toCharArray());
        try (Pkcs12SignatureToken signatureToken = createPkcs12Token(SignatureAlgorithm.ML_DSA_87, password)) {
            List<DSSPrivateKeyEntry> keys = signatureToken.getKeys();
            KSPrivateKeyEntry entry = (KSPrivateKeyEntry) keys.get(0);

            ToBeSigned toBeSigned = new ToBeSigned("Hello world".getBytes(StandardCharsets.UTF_8));

            SignatureValue signValue = signatureToken.sign(toBeSigned, SignatureAlgorithm.ML_DSA_87, entry);
            assertNotNull(signValue.getAlgorithm());
            LOG.info("Sig value : {}", Base64.getEncoder().encodeToString(signValue.getValue()));

            try {
                Signature sig = Signature.getInstance(
                        signValue.getAlgorithm().getJCEId(),
                        DSSSecurityProvider.getSecurityProviderName());
                sig.initVerify(entry.getCertificate().getPublicKey());
                sig.update(toBeSigned.getBytes());
                assertTrue(sig.verify(signValue.getValue()));
            } catch (GeneralSecurityException e) {
                Assertions.fail(e.getMessage());
            }
        }
    }


    private Pkcs12SignatureToken createPkcs12Token(SignatureAlgorithm signatureAlgorithm, PasswordProtection password) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(signatureAlgorithm.getJCEId(), DSSSecurityProvider.getSecurityProviderName());
        KeyPair keyPair = kpg.generateKeyPair();

        X500Name subject = new X500Name("CN=Test");
        Date notBefore = new Date();
        Date notAfter = new Date(notBefore.getTime() + 365L * 24 * 60 * 60 * 1000);
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                subject,
                BigInteger.valueOf(System.currentTimeMillis()),
                notBefore,
                notAfter,
                subject,
                keyPair.getPublic());
        ContentSigner contentSigner = new JcaContentSignerBuilder(signatureAlgorithm.getJCEId())
                .setProvider(DSSSecurityProvider.getSecurityProviderName())
                .build(keyPair.getPrivate());
        X509Certificate certificate = new JcaX509CertificateConverter()
                .setProvider(DSSSecurityProvider.getSecurityProviderName())
                .getCertificate(certBuilder.build(contentSigner));

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("test", keyPair.getPrivate(), password.getPassword(), new Certificate[]{certificate});
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ks.store(baos, password.getPassword());

        return new Pkcs12SignatureToken(baos.toByteArray(), password);
    }

}

