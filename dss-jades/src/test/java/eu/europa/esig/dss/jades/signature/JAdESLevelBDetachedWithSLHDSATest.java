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
package eu.europa.esig.dss.jades.signature;

import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlDigestMatcher;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.DigestMatcherType;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SigDMechanism;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.jades.JAdESSignatureParameters;
import eu.europa.esig.dss.jades.JAdESTimestampParameters;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.signature.DocumentSignatureService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

@Tag("enableDraftUsage")
@Tag("slow")
class JAdESLevelBDetachedWithSLHDSATest extends AbstractJAdESTestSignature {

    private static final String PROPERTY = "eu.europa.esig.dss.jades.pqc.enable_draft-ietf-cose-sphincs-plus";
    private static String original;

    @BeforeAll
    static void before() {
        original = System.getProperty(PROPERTY);
        System.setProperty(PROPERTY, "true");
    }

	private DocumentSignatureService<JAdESSignatureParameters, JAdESTimestampParameters> service;
	private JAdESSignatureParameters signatureParameters;
	private DSSDocument documentToSign;

	private String signingAlias;

	private static Stream<Arguments> data() {
		List<Arguments> args = new ArrayList<>();
		for (SigDMechanism sigDMechanism : Arrays.asList(SigDMechanism.NO_SIG_D, SigDMechanism.OBJECT_ID_BY_URI, SigDMechanism.OBJECT_ID_BY_URI_HASH)) {
			for (DigestAlgorithm referenceDigestAlgo : DigestAlgorithm.values()) {
				if (referenceDigestAlgo.getJAdESId() != null) {
					args.add(Arguments.of(SLH_DSA_SHA2_128S_GOOD_USER, sigDMechanism, DigestAlgorithm.SHA256, referenceDigestAlgo));
					args.add(Arguments.of(SLH_DSA_SHAKE_128S_GOOD_USER, sigDMechanism, DigestAlgorithm.SHAKE256_512, referenceDigestAlgo));
				}
			}
		}
		return args.stream();
	}

    @ParameterizedTest(name = "Sign detached with {0} certificate with SigDMechanism {1}. Digest : {2} - {3}")
	@MethodSource("data")
	void init(String alias, SigDMechanism sigDMechanism, DigestAlgorithm digestAlgorithm, DigestAlgorithm messageDigestAlgorithm) {
		this.signingAlias = alias;

		documentToSign = new FileDocument(new File("src/test/resources/sample.json"));

		signatureParameters = new JAdESSignatureParameters();
		signatureParameters.setSigningCertificate(getSigningCert());
		signatureParameters.setCertificateChain(getCertificateChain());
		signatureParameters.setSignaturePackaging(SignaturePackaging.DETACHED);
		signatureParameters.setSignatureLevel(SignatureLevel.JAdES_BASELINE_B);
        signatureParameters.setSigDMechanism(sigDMechanism);
        signatureParameters.setDigestAlgorithm(digestAlgorithm);
        signatureParameters.setReferenceDigestAlgorithm(messageDigestAlgorithm);

		service = new JAdESService(getOfflineCertificateVerifier());

		super.signAndVerify();
	}

	@Override
	public void signAndVerify() {
		// skip global test
	}

	@Override
	protected void checkDigestAlgorithm(DiagnosticData diagnosticData) {
		for (SignatureWrapper signatureWrapper : diagnosticData.getSignatures()) {
			assertNotNull(signatureWrapper.getDigestAlgorithm());
		}
	}

	@Override
	protected void checkSignatureAlgorithm(final DiagnosticData diagnosticData) {
		super.checkSignatureAlgorithm(diagnosticData);

		for (SignatureWrapper signatureWrapper : diagnosticData.getSignatures()) {
			assertEquals(getSignatureParameters().getSignatureAlgorithm(), signatureWrapper.getSignatureAlgorithm());
			assertEquals(EncryptionAlgorithm.SLH_DSA, signatureWrapper.getEncryptionAlgorithm());
			assertEquals(getSignatureParameters().getSignatureAlgorithm().getDigestAlgorithm(), signatureWrapper.getDigestAlgorithm());
			for (XmlDigestMatcher xmlDigestMatcher : signatureWrapper.getDigestMatchers()) {
				if (DigestMatcherType.JWS_SIGNING_INPUT == xmlDigestMatcher.getType()) {
					assertEquals(getSignatureParameters().getDigestAlgorithm(), xmlDigestMatcher.getDigestMethod());
				} else {
					assertEquals(signatureParameters.getReferenceDigestAlgorithm(), xmlDigestMatcher.getDigestMethod());
				}
			}
		}
	}

    @Override
    protected List<DSSDocument> getDetachedContents() {
        return Collections.singletonList(documentToSign);
    }

	@Override
	protected DocumentSignatureService<JAdESSignatureParameters, JAdESTimestampParameters> getService() {
		return service;
	}

	@Override
	protected JAdESSignatureParameters getSignatureParameters() {
		return signatureParameters;
	}

	@Override
	protected DSSDocument getDocumentToSign() {
		return documentToSign;
	}

	@Override
	protected String getSigningAlias() {
		return signingAlias;
	}

    @AfterAll
    static void after() {
        if (original == null) {
            System.clearProperty(PROPERTY);
        } else {
            System.setProperty(PROPERTY, original);
        }
    }

}