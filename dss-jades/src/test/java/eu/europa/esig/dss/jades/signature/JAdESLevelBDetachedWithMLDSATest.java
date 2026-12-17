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

@Tag("slow")
class JAdESLevelBDetachedWithMLDSATest extends AbstractJAdESTestSignature {

	private DocumentSignatureService<JAdESSignatureParameters, JAdESTimestampParameters> service;
	private JAdESSignatureParameters signatureParameters;
	private DSSDocument documentToSign;

	private String signingAlias;

	private static Stream<Arguments> data() {
		List<Arguments> args = new ArrayList<>();
		for (SigDMechanism sigDMechanism : Arrays.asList(SigDMechanism.NO_SIG_D, SigDMechanism.OBJECT_ID_BY_URI, SigDMechanism.OBJECT_ID_BY_URI_HASH)) {
			for (DigestAlgorithm digestAlgorithm : DigestAlgorithm.values()) {
				if (digestAlgorithm.getJAdESId() != null) {
					args.add(Arguments.of(ML_DSA_44_GOOD_USER, sigDMechanism, digestAlgorithm));
					args.add(Arguments.of(ML_DSA_65_GOOD_USER, sigDMechanism, digestAlgorithm));
					args.add(Arguments.of(ML_DSA_87_GOOD_USER, sigDMechanism, digestAlgorithm));
				}
			}
		}
		return args.stream();
	}

    @ParameterizedTest(name = "Sign detached with {0} certificate with SigDMechanism {1} and reference hash {2}")
	@MethodSource("data")
	void init(String signer, SigDMechanism sigDMechanism, DigestAlgorithm digestAlgorithm) {
		this.signingAlias = signer;

		documentToSign = new FileDocument(new File("src/test/resources/sample.json"));

		signatureParameters = new JAdESSignatureParameters();
		signatureParameters.setSigningCertificate(getSigningCert());
		signatureParameters.setCertificateChain(getCertificateChain());
		signatureParameters.setSignaturePackaging(SignaturePackaging.DETACHED);
		signatureParameters.setSignatureLevel(SignatureLevel.JAdES_BASELINE_B);
        signatureParameters.setSigDMechanism(sigDMechanism);
		signatureParameters.setDigestAlgorithm(DigestAlgorithm.SHAKE256_512);
		signatureParameters.setReferenceDigestAlgorithm(digestAlgorithm);

		service = new JAdESService(getOfflineCertificateVerifier());

		super.signAndVerify();
	}

	@Override
	protected void checkSignatureAlgorithm(final DiagnosticData diagnosticData) {
		super.checkSignatureAlgorithm(diagnosticData);

		for (SignatureWrapper signatureWrapper : diagnosticData.getSignatures()) {
			assertEquals(getSignatureParameters().getSignatureAlgorithm(), signatureWrapper.getSignatureAlgorithm());
			assertEquals(EncryptionAlgorithm.ML_DSA, signatureWrapper.getEncryptionAlgorithm());
			assertEquals(DigestAlgorithm.SHAKE256_512, signatureWrapper.getDigestAlgorithm());
			for (XmlDigestMatcher xmlDigestMatcher : signatureWrapper.getDigestMatchers()) {
				if (DigestMatcherType.JWS_SIGNING_INPUT == xmlDigestMatcher.getType()) {
					assertEquals(DigestAlgorithm.SHAKE256_512, xmlDigestMatcher.getDigestMethod());
				} else {
					assertEquals(signatureParameters.getReferenceDigestAlgorithm(), xmlDigestMatcher.getDigestMethod());
				}
			}
		}
	}

	@Override
	public void signAndVerify() {
		// skip global test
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

}