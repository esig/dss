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
package eu.europa.esig.dss.cades.signature;

import eu.europa.esig.dss.cades.CAdESSignatureParameters;
import eu.europa.esig.dss.cms.CMS;
import eu.europa.esig.dss.cms.CMSUtils;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.signature.DocumentSignatureService;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

@Tag("slow")
class CAdESLevelBWithMLDSATest extends AbstractCAdESTestSignature {

	private static final String HELLO_WORLD = "Hello World";

	private static final Map<SignatureAlgorithm, Collection<DigestAlgorithm>> allowedDigestAlgos = new HashMap<>();

	private DocumentSignatureService<CAdESSignatureParameters, CAdESTimestampParameters> service;
	private CAdESSignatureParameters signatureParameters;
	private DSSDocument documentToSign;

    private String signingAlias;

	static {
		allowedDigestAlgos.put(SignatureAlgorithm.ML_DSA_44, Arrays.asList(DigestAlgorithm.SHA256,
				DigestAlgorithm.SHA384, DigestAlgorithm.SHA512, DigestAlgorithm.SHA3_256, DigestAlgorithm.SHA3_384,
				DigestAlgorithm.SHA3_512, DigestAlgorithm.SHAKE128_256, DigestAlgorithm.SHAKE256, DigestAlgorithm.SHAKE256_512));
		allowedDigestAlgos.put(SignatureAlgorithm.ML_DSA_65, Arrays.asList(DigestAlgorithm.SHA384,
				DigestAlgorithm.SHA512, DigestAlgorithm.SHA3_384, DigestAlgorithm.SHA3_512, DigestAlgorithm.SHAKE256,
				DigestAlgorithm.SHAKE256_512));
		allowedDigestAlgos.put(SignatureAlgorithm.ML_DSA_87, Arrays.asList(DigestAlgorithm.SHA512,
				DigestAlgorithm.SHA3_512, DigestAlgorithm.SHAKE256, DigestAlgorithm.SHAKE256_512));
	}

    private static Stream<Arguments> data() {
		List<Arguments> args = new ArrayList<>();
		for (DigestAlgorithm messageDigestAlgorithm : DigestAlgorithm.values()) {
			args.add(Arguments.of(ML_DSA_44_GOOD_USER, messageDigestAlgorithm));
			args.add(Arguments.of(ML_DSA_65_GOOD_USER, messageDigestAlgorithm));
			args.add(Arguments.of(ML_DSA_87_GOOD_USER, messageDigestAlgorithm));
		}
        return args.stream();
    }

    @ParameterizedTest(name = "Sign with ML-DSA certificate with alias {0} and message digest {1}")
	@MethodSource("data")
	void init(String alias, DigestAlgorithm messageDigestAlgorithm) {
        this.signingAlias = alias;

		documentToSign = new InMemoryDocument(HELLO_WORLD.getBytes());

		signatureParameters = new CAdESSignatureParameters();
		signatureParameters.setSigningCertificate(getSigningCert());
		signatureParameters.setCertificateChain(getCertificateChain());
		signatureParameters.setSignaturePackaging(DigestAlgorithm.SHAKE256 == messageDigestAlgorithm
				|| DigestAlgorithm.SHAKE256_512 == messageDigestAlgorithm ? SignaturePackaging.DETACHED : SignaturePackaging.ENVELOPING);
		signatureParameters.setSignatureLevel(SignatureLevel.CAdES_BASELINE_B);
        signatureParameters.setDigestAlgorithm(DigestAlgorithm.SHAKE256_512);
        signatureParameters.setReferenceDigestAlgorithm(messageDigestAlgorithm);

		service = new CAdESService(getOfflineCertificateVerifier());

		SignatureAlgorithm signatureAlgorithm = signatureParameters.getSignatureAlgorithm();
		if (allowedDigestAlgos.get(signatureAlgorithm).contains(messageDigestAlgorithm)) {
			super.signAndVerify();

		} else {
			Exception exception = assertThrows(IllegalArgumentException.class, super::signAndVerify);
			switch (signatureAlgorithm) {
                case ML_DSA_44:
					assertEquals(String.format("ML-DSA-44 requires one of SHA256, SHA384, SHA512, " +
							"SHA3-256, SHA3-384, SHA3-512, SHAKE-128, SHAKE-256 as digest algorithm " +
							"(RFC 9882). Found message digest algorithm : %s", messageDigestAlgorithm.getName()),
							exception.getMessage());
					break;
				case ML_DSA_65:
					assertEquals(String.format("ML-DSA-65 requires one of SHA384, SHA512, " +
									"SHA3-384, SHA3-512, SHAKE-256 as digest algorithm " +
									"(RFC 9882). Found message digest algorithm : %s", messageDigestAlgorithm.getName()),
							exception.getMessage());
					break;
				case ML_DSA_87:
					assertEquals(String.format("ML-DSA-87 requires one of SHA512, SHA3-512, SHAKE-256 as digest algorithm " +
									"(RFC 9882). Found message digest algorithm : %s", messageDigestAlgorithm.getName()),
							exception.getMessage());
					break;
                default:
					fail(String.format("Unexpected signature algorithm : %s", signatureAlgorithm.getName()));
			}
		}
	}

	@Override
	protected List<DSSDocument> getDetachedContents() {
		return SignaturePackaging.DETACHED == signatureParameters.getSignaturePackaging()
				? Collections.singletonList(documentToSign) : Collections.emptyList();
	}

	@Override
	protected void onDocumentSigned(byte[] byteArray) {
		super.onDocumentSigned(byteArray);
		DigestAlgorithm digest = signatureParameters.getReferenceDigestAlgorithm();
		if (DigestAlgorithm.SHAKE256 == digest || DigestAlgorithm.SHAKE256_512 == digest) {
			CMS cms = CMSUtils.parseToCMS(new InMemoryDocument(byteArray));
			AlgorithmIdentifier digestIdentifier = cms.getSignerInfos().iterator().next().getDigestAlgorithmID();
			assertEquals(NISTObjectIdentifiers.id_shake256, digestIdentifier.getAlgorithm());
			assertNull(digestIdentifier.getParameters());
			assertEquals(1, cms.getDigestAlgorithmIDs().size());
			assertEquals(digestIdentifier, cms.getDigestAlgorithmIDs().iterator().next());
		}
	}

	@Override
	protected void checkMessageDigestAlgorithm(DiagnosticData diagnosticData) {
		// SHAKE256 produces 512 bits of output when used as a message digest algorithm in the CMS.
		DigestAlgorithm messageDigestAlgorithm = signatureParameters.getReferenceDigestAlgorithm();
		if (DigestAlgorithm.SHAKE256 == messageDigestAlgorithm) {
			messageDigestAlgorithm = DigestAlgorithm.SHAKE256_512;
		}

		SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
		assertEquals(signatureParameters.getSignatureAlgorithm(), signature.getSignatureAlgorithm());
		assertEquals(EncryptionAlgorithm.ML_DSA, signature.getEncryptionAlgorithm());
		assertEquals(DigestAlgorithm.SHAKE256_512, signature.getDigestAlgorithm());
		assertEquals(messageDigestAlgorithm, signature.getMessageDigest().getDigestMethod());
	}

	@Override
    protected void checkSignatureAlgorithm(final DiagnosticData diagnosticData) {
        super.checkSignatureAlgorithm(diagnosticData);

        for (SignatureWrapper signatureWrapper : diagnosticData.getSignatures()) {
            assertEquals(getSignatureParameters().getSignatureAlgorithm(), signatureWrapper.getSignatureAlgorithm());
        }
    }

	@Override
	public void signAndVerify() {
		// skip
	}

	@Override
	protected DocumentSignatureService<CAdESSignatureParameters, CAdESTimestampParameters> getService() {
		return service;
	}

	@Override
	protected CAdESSignatureParameters getSignatureParameters() {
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
