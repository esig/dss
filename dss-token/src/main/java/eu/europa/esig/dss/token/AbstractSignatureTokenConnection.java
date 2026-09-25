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
package eu.europa.esig.dss.token;

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.model.DSSException;
import eu.europa.esig.dss.model.Digest;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.token.digest.DigestInfoEncoder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Objects;

/**
 * The abstract implementation of a remote token connection
 */
public abstract class AbstractSignatureTokenConnection implements SignatureTokenConnection {

	private static final Logger LOG = LoggerFactory.getLogger(AbstractSignatureTokenConnection.class);

	/** Provider used to load a Signature instance */
	protected Provider provider;

	/**
	 * Default constructor.
	 * Uses the default security provider.
	 */
	protected AbstractSignatureTokenConnection() {
		// empty
	}

	/**
	 * Constructor with a custom security {@code Provider}.
	 * Adds the provider in java.security.Security.
	 *
	 * @param provider {@link Provider}
	 */
	protected AbstractSignatureTokenConnection(Provider provider) {
		if (provider != null) {
			Security.addProvider(provider);
		}
		this.provider = provider;
	}

	@Override
	public SignatureValue sign(ToBeSigned toBeSigned, DigestAlgorithm digestAlgorithm, DSSPrivateKeyEntry keyEntry) throws DSSException {
		EncryptionAlgorithm encryptionAlgorithm = keyEntry.getEncryptionAlgorithm();
		SignatureAlgorithm signatureAlgorithm = getSignatureAlgorithm(encryptionAlgorithm, digestAlgorithm);
		return sign(toBeSigned, signatureAlgorithm, keyEntry);
	}

	@Override
	public SignatureValue sign(ToBeSigned toBeSigned, SignatureAlgorithm signatureAlgorithm, DSSPrivateKeyEntry keyEntry)
			throws DSSException {
		assertEncryptionAlgorithmValid(signatureAlgorithm, keyEntry);

		final String javaSignatureAlgorithm = signatureAlgorithm.getJCEId();
		final byte[] bytes = toBeSigned.getBytes();
		AlgorithmParameterSpec param = initParameters(signatureAlgorithm, signatureAlgorithm.getDigestAlgorithm());

		try {
			final byte[] signatureValue = sign(bytes, javaSignatureAlgorithm, param, keyEntry);
			SignatureValue value = new SignatureValue();
			value.setAlgorithm(signatureAlgorithm);
			value.setValue(signatureValue);
			return value;
		} catch (Exception e) {
			throw new DSSException(String.format("Unable to sign : %s", e.getMessage()), e);
		}
	}

	@Override
	public SignatureValue signDigest(Digest digest, DSSPrivateKeyEntry keyEntry) throws DSSException {
		final EncryptionAlgorithm encryptionAlgorithm = keyEntry.getEncryptionAlgorithm();
		final SignatureAlgorithm signatureAlgorithm = getRawSignatureAlgorithm(encryptionAlgorithm);
		return signDigest(digest, signatureAlgorithm, keyEntry);
	}

	@Override
	public SignatureValue signDigest(Digest digest, SignatureAlgorithm signatureAlgorithm, DSSPrivateKeyEntry keyEntry)
			throws DSSException {
		assertConfigurationValid(digest, signatureAlgorithm, keyEntry);

		final String javaSignatureAlgorithm = getRawSignatureAlgorithm(signatureAlgorithm.getEncryptionAlgorithm()).getJCEId();
		digest = ensureDigestUniform(signatureAlgorithm, digest);

		final byte[] digestedBytes = digest.getValue();
		AlgorithmParameterSpec param = initParameters(signatureAlgorithm, digest.getAlgorithm());
		try {
			final byte[] signatureValue = sign(digestedBytes, javaSignatureAlgorithm, param, keyEntry);
			SignatureValue value = new SignatureValue();
			value.setAlgorithm(getSignatureAlgorithm(signatureAlgorithm.getEncryptionAlgorithm(), digest.getAlgorithm()));
			value.setValue(signatureValue);
			return value;
		} catch (Exception e) {
			throw new DSSException(String.format("Unable to sign digest : %s", e.getMessage()), e);
		}
	}

	/**
	 * This method ensures the digest value is provided in the correct format for signing according
	 * to the given {@code signatureAlgorithm}
	 * NOTE: When RSA (without PSS) is used, the digest value shall be ASN.1 DigestInfo encoded before signing
	 *
	 * @param signatureAlgorithm {@link SignatureAlgorithm} to be used on signing
	 * @param digest {@link Digest} to verify
	 * @return {@link Digest} containing an encoded digest value, when needed
	 */
	protected Digest ensureDigestUniform(SignatureAlgorithm signatureAlgorithm, Digest digest) {
		if (EncryptionAlgorithm.RSA == signatureAlgorithm.getEncryptionAlgorithm() && !DigestInfoEncoder.isEncoded(digest.getValue())) {
			byte[] encodedDigest = DigestInfoEncoder.encode(digest.getAlgorithm().getOid(), digest.getValue());
			digest = new Digest(digest.getAlgorithm(), encodedDigest);
		}
		return digest;
	}

	/**
	 * This method instantiates signature parameters, when applicable
	 *
	 * @param signatureAlgorithm {@link SignatureAlgorithm} used on signing
	 * @param digestAlgorithm {@link DigestAlgorithm} used to compute the digest value
	 * @return {@link AlgorithmParameterSpec}
	 */
	protected AlgorithmParameterSpec initParameters(SignatureAlgorithm signatureAlgorithm, DigestAlgorithm digestAlgorithm) {
		if (EncryptionAlgorithm.RSASSA_PSS == signatureAlgorithm.getEncryptionAlgorithm()) {
			return createPSSParam(digestAlgorithm);
		}
		return null;
	}

	private byte[] sign(final byte[] bytes, final String javaSignatureAlgorithm, final AlgorithmParameterSpec param,
						final DSSPrivateKeyEntry keyEntry) throws GeneralSecurityException {
		if (!(keyEntry instanceof DSSPrivateKeyAccessEntry)) {
			throw new IllegalArgumentException("Only DSSPrivateKeyAccessEntry are supported");
		}
		LOG.info("Signature algorithm : {}", javaSignatureAlgorithm);
		final Signature signature = getSignatureInstance(javaSignatureAlgorithm);
		if (param != null) {
			signature.setParameter(param);
		}
		signature.initSign(((DSSPrivateKeyAccessEntry) keyEntry).getPrivateKey());
		signature.update(bytes);
		return signature.sign();
	}

	/**
	 * This method returns a SignatureAlgorithm for the given configuration.
	 * Throws an exception if no algorithm is found.
	 *
	 * @param encryptionAlgorithm {@link EncryptionAlgorithm}
	 * @param digestAlgorithm {@link DigestAlgorithm}
	 * @return {@link SignatureAlgorithm}
	 */
	private SignatureAlgorithm getSignatureAlgorithm(EncryptionAlgorithm encryptionAlgorithm, DigestAlgorithm digestAlgorithm) {
		SignatureAlgorithm signatureAlgorithm = SignatureAlgorithm.getAlgorithm(encryptionAlgorithm, digestAlgorithm);
		if (signatureAlgorithm == null) {
			throw new UnsupportedOperationException(String.format("The SignatureAlgorithm is not found for the given configuration " +
					"[EncryptionAlgorithm: %s; DigestAlgorithm: %s]",
					encryptionAlgorithm, digestAlgorithm));
		}
		return signatureAlgorithm;
	}

	/**
	 * This method returns a RAW SignatureAlgorithm with null DigestAlgorithm value,
	 * because the data to be signed is already digested
	 *
	 * @param encryptionAlgorithm {@link EncryptionAlgorithm}
	 * @return {@link SignatureAlgorithm}
	 */
	private SignatureAlgorithm getRawSignatureAlgorithm(EncryptionAlgorithm encryptionAlgorithm) {
		SignatureAlgorithm signatureAlgorithm = SignatureAlgorithm.getAlgorithm(encryptionAlgorithm, null);
		if (signatureAlgorithm == null) {
			throw new UnsupportedOperationException(String.format("The SignatureAlgorithm for digest signing is not found " +
							"for the given configuration [EncryptionAlgorithm: %s]",
					encryptionAlgorithm));
		}
		return signatureAlgorithm;
	}

	/**
	 * Returns the {@code java.security.Signature} instance for the given {@code javaSignatureAlgorithm}
	 *
	 * @param javaSignatureAlgorithm {@link String} representing the Java name of a signature algorithm
	 * @return {@link Signature}
	 * @throws NoSuchAlgorithmException if the algorithm is not found
	 */
	protected Signature getSignatureInstance(final String javaSignatureAlgorithm) throws NoSuchAlgorithmException {
		if (provider != null) {
			return Signature.getInstance(javaSignatureAlgorithm, provider);
		} else {
			return Signature.getInstance(javaSignatureAlgorithm);
		}
	}

	/**
	 * Creates {@code java.security.spec.AlgorithmParameterSpec} for the given {@code digestAlgo}
	 *
	 * @param digestAlgo {@link DigestAlgorithm}
	 * @return {@link AlgorithmParameterSpec}
	 */
	protected AlgorithmParameterSpec createPSSParam(DigestAlgorithm digestAlgo) {
		String digestJavaName = digestAlgo.getJavaName();
		return new PSSParameterSpec(digestJavaName, "MGF1", new MGF1ParameterSpec(digestJavaName), digestAlgo.getSaltLength(), 1);
	}

	private void assertConfigurationValid(Digest digest, SignatureAlgorithm signatureAlgorithm, DSSPrivateKeyEntry keyEntry) {
		assertEncryptionAlgorithmValid(signatureAlgorithm, keyEntry);
		assertDigestAlgorithmValid(digest, signatureAlgorithm);
	}

	private void assertEncryptionAlgorithmValid(SignatureAlgorithm signatureAlgorithm, DSSPrivateKeyEntry keyEntry) {
		Objects.requireNonNull(signatureAlgorithm, "SignatureAlgorithm shall be provided.");
		Objects.requireNonNull(signatureAlgorithm.getEncryptionAlgorithm(), "EncryptionAlgorithm shall be provided within the SignatureAlgorithm.");
		Objects.requireNonNull(keyEntry, "keyEntry shall be provided.");
		if (!signatureAlgorithm.getEncryptionAlgorithm().isEquivalent(keyEntry.getEncryptionAlgorithm())) {
			throw new IllegalArgumentException(String.format("The provided SignatureAlgorithm '%s' cannot be used to sign with " +
					"the token's implied EncryptionAlgorithm '%s'", signatureAlgorithm.getName(), keyEntry.getEncryptionAlgorithm().getName()));
		}

        if (EncryptionAlgorithm.ML_DSA == keyEntry.getEncryptionAlgorithm() || EncryptionAlgorithm.SLH_DSA == keyEntry.getEncryptionAlgorithm()) {
            SignatureAlgorithm keySignatureAlgorithm = SignatureAlgorithm.forJAVA(keyEntry.getCertificate().getPublicKey().getAlgorithm());
            if (keySignatureAlgorithm.isPQCAlgorithm() && !keySignatureAlgorithm.equals(signatureAlgorithm)) {
                throw new IllegalArgumentException(String.format("The provided SignatureAlgorithm '%s' cannot be used with " +
                        "the token's SignatureAlgorithm '%s'", signatureAlgorithm.getName(), keySignatureAlgorithm.getName()));
            }
        }
	}

	private void assertDigestAlgorithmValid(Digest digest, SignatureAlgorithm signatureAlgorithm) {
		if (signatureAlgorithm.getDigestAlgorithm() != null && signatureAlgorithm.getDigestAlgorithm() != digest.getAlgorithm()) {
			throw new IllegalArgumentException(String.format("The DigestAlgorithm '%s' provided withing a SignatureAlgorithm " +
							"does not match the one used to compute the Digest : '%s'!",
					signatureAlgorithm.getDigestAlgorithm().getName(), digest.getAlgorithm().getName()));
		}
	}

}
