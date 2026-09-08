package eu.europa.esig.dss.jaxb.parsers;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;

/**
 * Parses the {@code SignatureAlgorithm}
 */
public class SignatureAlgorithmParser {

	/**
	 * Default constructor
	 */
	private SignatureAlgorithmParser() {
		// empty
	}

	/**
	 * Parses the value and returns {@code SignatureAlgorithm}
	 *
	 * @param v {@link String} to parse
	 * @return {@link SignatureAlgorithm}
	 */
	public static SignatureAlgorithm parse(String v) {
		if (v != null) {
			return SignatureAlgorithm.forJAVA(v);
		}
		return null;
	}

	/**
	 * Gets a text name of the value
	 *
	 * @param v {@link SignatureAlgorithm}
	 * @return {@link String}
	 */
	public static String print(SignatureAlgorithm v) {
		if (v != null) {
			return v.getJCEId();
		}
		return null;
	}

}
