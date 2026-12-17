/**
 * DSS - Digital Signature Services
 * Copyright (C) 2015 European Commission, provided under the CEF programme
 * <p>
 * This file is part of the "DSS - Digital Signature Services" project.
 * <p>
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 * <p>
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 * <p>
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */
package eu.europa.esig.dss.pades.signature.suite;

import eu.europa.esig.dss.alert.LogOnStatusAlert;
import eu.europa.esig.dss.alert.SilentOnStatusAlert;
import eu.europa.esig.dss.crl.CRLUtils;
import eu.europa.esig.dss.diagnostic.CertificateRevocationWrapper;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.RevocationOrigin;
import eu.europa.esig.dss.enumerations.RevocationType;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.pades.validation.PDFDocumentValidator;
import eu.europa.esig.dss.spi.validation.CertificateVerifier;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.CRLSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.CRLToken;
import eu.europa.esig.dss.spi.x509.revocation.ocsp.OCSPSource;
import eu.europa.esig.dss.spi.x509.revocation.ocsp.OCSPToken;
import eu.europa.esig.dss.spi.x509.tsp.KeyEntityTSPSource;
import eu.europa.esig.dss.validation.reports.Reports;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.RepeatedTest;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Standalone reproduction, DSS only (default OCSP-first strategy and default revocation data verifier).
 * <p>
 * A PDF is signed at PAdES-BASELINE-LT by certificate A, then signed again at PAdES-BASELINE-LT by certificate B.
 * A and B are issued by the same CA. At the time of the second signature, A (short-lived) is expired.
 * <p>
 * During the LT extension, the fresh OCSP response of A is rejected (thisUpdate after notAfter) and the CA CRL
 * (with ExpiredCertsOnCRL) is used for A.
 * <ul>
 *     <li>DSS 6.4: the CRL is linked to B, but it is not fresh for B's signature: the OCSP response of B is requested.</li>
 *     <li>DSS 6.5 / 6.5.1: the CRL is returned for B as an external revocation token, which disables
 *     {@code isRevocationDataRefreshNeeded} in {@code SignatureValidationContext#findRevocationData}:
 *     the OCSP response of B is never requested.</li>
 * </ul>
 * The result depends on the {@code HashMap} order of the certificates to process (A before B),
 * so the scenario is repeated with new signer certificates.
 * <p>
 * Run: {@code mvn test -Ddss.version=6.4} (passes) and {@code mvn test -Ddss.version=6.5.1} (fails).
 */
class ExternalCrlFreshnessTest {

    private static final Instant NOW = Instant.now();
    private static final String OCSP_URL = "http://ocsp.example.com";
    private static final String CRL_URL = "http://crl.example.com/ca.crl";

    private static KeyPair caKeyPair;
    private static CertificateToken ca;
    private static KeyPair tsaKeyPair;
    private static CertificateToken tsa;

    @BeforeAll
    static void setUpPki() {
        caKeyPair = generateKeyPair();
        ca = certificate("CN=CA", caKeyPair, NOW.minus(Duration.ofDays(30)), NOW.plus(Duration.ofDays(365)), true, false);
        tsaKeyPair = generateKeyPair();
        tsa = certificate("CN=TSA", tsaKeyPair, NOW.minus(Duration.ofDays(30)), NOW.plus(Duration.ofDays(365)), false, true);
    }

    @RepeatedTest(10)
    void new_signer_ocsp_response_is_requested_on_already_signed_pdf() {
        assertTrue(newSignerHasOcspResponse());
    }

    private static boolean newSignerHasOcspResponse() {
        // Short-lived signer certificates of the same CA: A is expired at the time of the second signature
        KeyPair previousSignerKeyPair = generateKeyPair();
        CertificateToken previousSigner = certificate("CN=Signer A", previousSignerKeyPair,
                NOW.minus(Duration.ofHours(2)), NOW.minus(Duration.ofHours(1)), false, false);
        KeyPair signerKeyPair = generateKeyPair();
        CertificateToken signer = certificate("CN=Signer B", signerKeyPair,
                NOW.minus(Duration.ofMinutes(5)), NOW.plus(Duration.ofMinutes(5)), false, false);

        // First LT signature, when A was valid
        Date previousSigningTime = Date.from(NOW.minus(Duration.ofMinutes(90)));
        DSSDocument originalDocument = new InMemoryDocument(PAdESDoubleSignatureTest.class.getResourceAsStream("/sample.pdf"));
        DSSDocument alreadySigned = sign(service(() -> previousSigningTime), originalDocument, previousSigner,
                previousSignerKeyPair.getPrivate(), previousSigningTime);

        // Second LT signature, now
        DSSDocument signed = sign(service(Date::new), alreadySigned, signer, signerKeyPair.getPrivate(), new Date());

        PDFDocumentValidator validator = new PDFDocumentValidator(signed);
        validator.setCertificateVerifier(offlineCertificateVerifier());

        Reports reports = validator.validateDocument();
        reports.print();

        List<RevocationType> revocationTypes = reports.getDiagnosticData()
                .getUsedCertificateById(signer.getDSSIdAsString())
                .getCertificateRevocationData().stream()
                .map(CertificateRevocationWrapper::getRevocationType).collect(Collectors.toList());
        return revocationTypes.contains(RevocationType.OCSP);
    }

    /**
     * Default DSS PAdES service with offline OCSP, CRL and time-stamp sources
     *
     * @param time the production time of the OCSP responses and time-stamps
     */
    private static PAdESService service(Supplier<Date> time) {
        CertificateVerifier certificateVerifier = new CommonCertificateVerifier();
        certificateVerifier.setOcspSource(ocspSource(time));
        certificateVerifier.setCrlSource(crlSource());
        certificateVerifier.setTrustedCertSources(trustedSource());
        // The first signature is expired at the time of the second one
        certificateVerifier.setAlertOnExpiredCertificate(new LogOnStatusAlert());
        certificateVerifier.setAlertOnMissingRevocationData(new LogOnStatusAlert());

        PAdESService service = new PAdESService(certificateVerifier);
        KeyEntityTSPSource tspSource = new KeyEntityTSPSource(tsaKeyPair.getPrivate(), tsa, Arrays.asList(tsa, ca));
        tspSource.setTsaPolicy("1.2.3.4");
        tspSource.setProductionTime(time.get());
        service.setTspSource(tspSource);
        return service;
    }

    private static CertificateVerifier offlineCertificateVerifier() {
        CertificateVerifier certificateVerifier = new CommonCertificateVerifier(true);
        certificateVerifier.setAlertOnMissingRevocationData(new SilentOnStatusAlert());
        certificateVerifier.setAlertOnExpiredCertificate(new SilentOnStatusAlert());
        certificateVerifier.setTrustedCertSources(trustedSource());
        return certificateVerifier;
    }

    private static CommonTrustedCertificateSource trustedSource() {
        CommonTrustedCertificateSource trustedSource = new CommonTrustedCertificateSource();
        trustedSource.addCertificate(ca);
        return trustedSource;
    }

    /**
     * OCSP responses signed by the CA, GOOD status, thisUpdate = producedAt
     */
    private static OCSPSource ocspSource(Supplier<Date> producedAt) {
        return (certificateToken, issuerCertificateToken) -> ocspToken(certificateToken, issuerCertificateToken, producedAt.get());
    }

    /**
     * CA CRL without revoked certificate, which keeps the expired certificates (ExpiredCertsOnCRL)
     */
    private static CRLSource crlSource() {
        return (certificateToken, issuerCertificateToken) -> crlToken(certificateToken, issuerCertificateToken);
    }

    private static OCSPToken ocspToken(CertificateToken certificate, CertificateToken issuer, Date producedAt) {
        try {
            CertificateID certificateID = new CertificateID(
                    new JcaDigestCalculatorProviderBuilder().build().get(CertificateID.HASH_SHA1),
                    new X509CertificateHolder(issuer.getEncoded()), certificate.getSerialNumber());
            BasicOCSPResp basicOCSPResp = new BasicOCSPRespBuilder(new RespID(new X500Name(issuer.getSubject().getRFC2253())))
                    .addResponse(certificateID, CertificateStatus.GOOD, producedAt,
                            Date.from(producedAt.toInstant().plus(Duration.ofDays(1))))
                    .build(contentSigner(caKeyPair.getPrivate()), new X509CertificateHolder[0], producedAt);
            OCSPToken ocspToken = new OCSPToken(basicOCSPResp, basicOCSPResp.getResponses()[0], certificate, issuer);
            ocspToken.setExternalOrigin(RevocationOrigin.EXTERNAL);
            ocspToken.setSourceURL(OCSP_URL);
            return ocspToken;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static CRLToken crlToken(CertificateToken certificate, CertificateToken issuer) {
        try {
            X509v2CRLBuilder builder = new X509v2CRLBuilder(new X500Name(issuer.getSubject().getRFC2253()),
                    Date.from(NOW.minus(Duration.ofMinutes(10))));
            builder.setNextUpdate(Date.from(NOW.plus(Duration.ofDays(1))));
            builder.addExtension(Extension.expiredCertsOnCRL, false,
                    new ASN1GeneralizedTime(Date.from(NOW.minus(Duration.ofDays(30)))));
            byte[] crl = builder.build(contentSigner(caKeyPair.getPrivate())).getEncoded();
            CRLToken crlToken = new CRLToken(certificate, CRLUtils.buildCRLValidity(CRLUtils.buildCRLBinary(crl), issuer));
            crlToken.setExternalOrigin(RevocationOrigin.EXTERNAL);
            crlToken.setSourceURL(CRL_URL);
            return crlToken;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static DSSDocument sign(PAdESService service, DSSDocument document, CertificateToken certificate,
                                    PrivateKey key, Date signingDate) {
        PAdESSignatureParameters parameters = new PAdESSignatureParameters();
        parameters.setSignatureLevel(SignatureLevel.PAdES_BASELINE_LT);
        parameters.setDigestAlgorithm(DigestAlgorithm.SHA256);
        parameters.setSigningCertificate(certificate);
        parameters.setCertificateChain(ca);
        parameters.bLevel().setSigningDate(signingDate);

        ToBeSigned toBeSigned = service.getDataToSign(document, parameters);
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(key);
            signature.update(toBeSigned.getBytes());
            return service.signDocument(document, parameters, new SignatureValue(SignatureAlgorithm.RSA_SHA256, signature.sign()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static CertificateToken certificate(String subject, KeyPair keyPair, Instant notBefore, Instant notAfter,
                                                boolean ca, boolean timestamping) {
        try {
            X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                    new X500Name(ca ? subject : "CN=CA"),
                    BigInteger.valueOf(System.nanoTime()),
                    Date.from(notBefore),
                    Date.from(notAfter),
                    new X500Name(subject),
                    keyPair.getPublic());
            if (ca) {
                builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
                builder.addExtension(Extension.keyUsage, true,
                        new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature));
            } else {
                builder.addExtension(Extension.authorityInfoAccess, false, new AuthorityInformationAccess(
                        AccessDescription.id_ad_ocsp, new GeneralName(GeneralName.uniformResourceIdentifier, OCSP_URL)));
                GeneralNames crlUrl = new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, CRL_URL));
                builder.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[]{
                        new DistributionPoint(new DistributionPointName(crlUrl), null, null)}));
            }
            if (timestamping) {
                builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
            }
            PrivateKey issuerKey = ca ? keyPair.getPrivate() : caKeyPair.getPrivate();
            return new CertificateToken(new JcaX509CertificateConverter().getCertificate(builder.build(contentSigner(issuerKey))));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static ContentSigner contentSigner(PrivateKey key) throws Exception {
        return new JcaContentSignerBuilder("SHA256withRSA").build(key);
    }

}