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
package eu.europa.esig.dss.xades.reference;

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.xades.DSSObject;

import java.io.Serializable;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.List;

/**
 * Defines a ds:Reference element to be built
 */
public class DSSReference implements Serializable {

	private static final long serialVersionUID = 1121091037126466008L;

	/** The Id attribute of the reference */
	private String id;

	/** The URI attribute of the reference */
	private URI uri;

	/** The Type attribute of the reference */
	private String type;

	/** The DigestAlgorithm of the reference to compute digest value */
	private DigestAlgorithm digestMethod = DigestAlgorithm.SHA512;

	/** The referenced data */
	private DSSDocument contents;

	/** List of transforms to be performed */
	private List<DSSTransform> transforms;

	/** When set, defines the ds:Object element to be incorporated within the signature */
	private DSSObject object;

	/**
	 * The default constructor
	 */
	public DSSReference() {
		// empty
	}

	/**
	 * Gets Id attribute of the reference
	 *
	 * @return {@link String}
	 */
	public String getId() {
		return id;
	}

	/**
	 * Sets Id attribute of the reference
	 *
	 * @param id {@link String}
	 */
	public void setId(String id) {
		this.id = id;
	}

	/**
	 * Gets URI attribute of the reference
	 *
	 * @return {@link URI}
	 */
	public URI getUri() {
		return uri;
	}

	/**
	 * Sets URI attribute of the reference from a String.
	 * This method threats the {@code uri} value as an URI to external document or a fragment.
	 * For a bigger control, please use the {@link #setUri(URI)} method.
	 *
	 * @param uri {@link String}
	 */
	public void setUri(String uri) {
		if (uri == null) {
			this.uri = null;
			return;
		}

		try {
			if (uri.startsWith("#")) {
				this.uri = new URI(null, null, null, null, uri.substring(1));
			} else {
				this.uri = new URI(null, null, uri, null, null);
			}
		} catch (URISyntaxException e) {
            throw new IllegalArgumentException(String.format("Invalid URI : %s", uri));
        }
	}

	/**
	 * Sets URI attribute of the reference
	 *
	 * @param uri {@link URI}
	 */
	public void setUri(URI uri) {
		this.uri = uri;
	}

	/**
	 * Gets Type attribute of the reference
	 *
	 * @return {@link String}
	 */
	public String getType() {
		return type;
	}

	/**
	 * Sets Type attribute of the reference
	 *
	 * @param type {@link String}
	 */
	public void setType(String type) {
		this.type = type;
	}

	/**
	 * Gets DigestAlgorithm to use for digest value computation
	 *
	 * @return {@link DigestAlgorithm}
	 */
	public DigestAlgorithm getDigestMethodAlgorithm() {
		return digestMethod;
	}

	/**
	 * Sets DigestAlgorithm to use for digest value computation
	 * Default : DigestAlgorithm.SHA256
	 *
	 * @param digestMethod {@link DigestAlgorithm}
	 */
	public void setDigestMethodAlgorithm(DigestAlgorithm digestMethod) {
		this.digestMethod = digestMethod;
	}

	/**
	 * Gets a list of transforms to perform
	 *
	 * @return a list of {@link DSSTransform}s
	 */
	public List<DSSTransform> getTransforms() {
		return transforms;
	}

	/**
	 * Sets a list of transforms to perform
	 *
	 * @param transforms a list of {@link DSSTransform}s
	 */
	public void setTransforms(List<DSSTransform> transforms) {
		this.transforms = transforms;
	}

	/**
	 * Gets the original referenced document content
	 *
	 * @return {@link DSSDocument}
	 */
	public DSSDocument getContents() {
		return contents;
	}

	/**
	 * Sets the original referenced document content
	 *
	 * @param contents {@link DSSDocument}
	 */
	public void setContents(DSSDocument contents) {
		this.contents = contents;
	}

	/**
	 * Gets ds:Object element's structure to be incorporated within the signature
	 *
	 * @return {@link DSSObject}
	 */
	public DSSObject getObject() {
		return object;
	}

	/**
	 * Sets the pre-defined ds:Object element to be incorporated within the signature.
	 *
	 * NOTE : if not set, the basic ds:Object creation will be proceeded, when required
	 *
	 * @param object {@link DSSObject}
	 */
	public void setObject(DSSObject object) {
		this.object = object;
	}

	@Override
	public String toString() {
		return "DSSReference{" + "id='" + id + '\'' + ", uri='" + uri + '\'' + ", type='" + type + '\'' +
				", digestMethod=" + digestMethod + ", contents=" + contents + ", transforms=" + transforms +
				", object=" + object + '}';
	}

}
