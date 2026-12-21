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
package eu.europa.esig.dss.asic.cades.validation;

import eu.europa.esig.dss.asic.common.ASiCContent;
import eu.europa.esig.dss.asic.common.ASiCUtils;
import eu.europa.esig.dss.asic.common.validation.ASiCManifestParser;
import eu.europa.esig.dss.enumerations.ASiCContainerType;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.utils.Utils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

/**
 * Class containing utils methods for dealing with ASiC with CAdES container
 *
 */
public class ASiCWithCAdESUtils {

	private static final Logger LOG = LoggerFactory.getLogger(ASiCWithCAdESUtils.class);

	/** The default Archive Manifest filename */
	public static final String DEFAULT_ARCHIVE_MANIFEST_FILENAME = ASiCUtils.META_INF_FOLDER +
			ASiCUtils.ASIC_ARCHIVE_MANIFEST_FILENAME + ASiCUtils.XML_EXTENSION;

	/**
	 * Utils class
	 */
	private ASiCWithCAdESUtils() {
		// empty
	}
	
	/**
	 * Returns a list of signed documents by a signature with a given {@code signatureFilename}
	 * 
	 * @param extractResult {@link ASiCContent} representing an ASiC container extraction result
	 * @param signatureFilename {@link String} a filename of a signature to get extracted document for
	 * @return a list of {@link DSSDocument}s
	 */
	public static DSSDocument getSignedDocument(ASiCContent extractResult, String signatureFilename) {
		ASiCContainerType type = extractResult.getContainerType();
		if (ASiCContainerType.ASiC_S.equals(type) && extractResult.getRootLevelSignedDocuments().size() == 1) {
			return extractResult.getRootLevelSignedDocuments().iterator().next(); // Collection size should be equal 1

		} else if (ASiCContainerType.ASiC_E.equals(type)) {
			// the manifest file is signed
			List<DSSDocument> manifestDocuments = extractResult.getManifestDocuments();
			List<DSSDocument> signatureDocuments = extractResult.getSignatureDocuments();
			if (Utils.collectionSize(manifestDocuments) == 1 && Utils.collectionSize(signatureDocuments) == 1) {
				return manifestDocuments.iterator().next();
			}
			// we need to check the manifest file and its digest
			DSSDocument linkedManifest = ASiCManifestParser.getLinkedManifest(extractResult.getManifestDocuments(), signatureFilename);
			if (linkedManifest != null) {
				return linkedManifest;
			} else {
				return null; // related manifest not found
			}
		}
		LOG.warn("Unable to extract a signed document. Reason : Unknown asic container type.");
		return null;
	}

	/**
	 * Returns referenceDigestAlgorithm if exists, signatureDigestAlgorithm otherwise
	 *
	 * @param signatureDigestAlgorithm {@link DigestAlgorithm} used on signature creation
	 * @param referenceDigestAlgorithm {@link DigestAlgorithm} used on references creation, if defined
	 * @return {@link DigestAlgorithm}
	 */
	public static DigestAlgorithm getReferenceDigestAlgorithmOrDefault(
			DigestAlgorithm signatureDigestAlgorithm, DigestAlgorithm referenceDigestAlgorithm) {
		DigestAlgorithm digestAlgorithm;
		if (referenceDigestAlgorithm != null) {
			digestAlgorithm = referenceDigestAlgorithm;

			if (digestAlgorithm.getUri() == null) {
				throw new IllegalArgumentException(String.format("The Reference DigestAlgorithm '%s' is not supported for ASiC with CAdES creation! " +
						"Define another algorithm within #setReferenceDigestAlgorithm method.", digestAlgorithm));
			}

		} else {
			digestAlgorithm = signatureDigestAlgorithm;
			if (digestAlgorithm == null || digestAlgorithm.getUri() == null) {
				LOG.debug("No reference digest algorithm detected and the signature digest algorithm is {} " +
						"not supported for ASiC with CAdES references! Defaulting to SHA-512.", digestAlgorithm);
				digestAlgorithm = DigestAlgorithm.SHA512;
			}
		}
		return digestAlgorithm;
	}

}
