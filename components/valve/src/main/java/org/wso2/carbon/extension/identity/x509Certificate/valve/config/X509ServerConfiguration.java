/*
 *  Copyright (c) 2019, WSO2 Inc. (http://www.wso2.org) All Rights Reserved.
 *
 *  WSO2 Inc. licenses this file to you under the Apache License,
 *  Version 2.0 (the "License"); you may not use this file except
 *  in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing,
 *  software distributed under the License is distributed on an
 *  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 *  KIND, either express or implied.  See the License for the
 *  specific language governing permissions and limitations
 *  under the License.
 *
 */
package org.wso2.carbon.extension.identity.x509Certificate.valve.config;

import org.apache.axiom.om.OMElement;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.identity.core.util.IdentityConfigParser;
import org.wso2.carbon.identity.core.util.IdentityCoreConstants;
import org.wso2.carbon.utils.CarbonUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

import javax.xml.namespace.QName;

/**
 * Runtime representation of the X509 Configuration as configured through identity.xml
 */
public class X509ServerConfiguration {

    private static final Log log = LogFactory.getLog(X509ServerConfiguration.class);
    private static final X509ServerConfiguration INSTANCE = new X509ServerConfiguration();
    private static final String CONFIG_ELEM_X509 = "X509";
    private static final String CONFIG_ELEM_X509_REQUEST_HEADER = "X509RequestHeaderName";
    private static final String CONFIG_ELEM_X509_REQUEST_HEADER_ENCODED = "X509RequestHeaderEncoded";
    private static final String CONFIG_ELEM_X509_TRUSTED_CERTIFICATE_VALIDATION_ENABLED =
            "TrustedCertificateValidationEnabled";
    private static final String CONFIG_ELEM_X509_TRUSTED_CERTIFICATES = "TrustedCertificates";
    private static final String CONFIG_ELEM_X509_TRUSTED_CERTIFICATE = "TrustedCertificate";
    private static final String CONFIG_ELEM_X509_TRUSTED_CERT_ISSUER_DN = "IssuerDN";
    private static final String CONFIG_ELEM_X509_TRUSTED_CERT_THUMBPRINT = "SHA256Thumbprint";

    private String x509requestHeader = "X-SSL-CERT";
    private boolean x509RequestHeaderEncoded = false;
    private boolean trustedCertificateValidationEnabled = true;
    private List<TrustedCertificate> trustedCertificates = Collections.emptyList();

    private X509ServerConfiguration() {

        buildX509ServerConfiguration();
    }

    public static X509ServerConfiguration getInstance() {

        CarbonUtils.checkSecurity();
        return INSTANCE;
    }

    /**
     * Get the name of the X.509 request header according to the identity xml configuration value.
     *
     * @return name of the X.509 request header
     */
    public String getX509requestHeader() {

        return x509requestHeader;
    }

    /**
     * Check whether the X.509 request header is encoded according to the identity xml configuration value.
     *
     * @return true if the X.509 request header is encoded
     */
    public boolean isX509RequestHeaderEncoded() {

        return x509RequestHeaderEncoded;
    }

    /**
     * Check whether the trusted certificate validation feature is switched on. Unlike
     * {@link #isTrustedCertificate(String, String)}, this says nothing about any particular certificate.
     *
     * @return true unless it is explicitly disabled through the identity xml configuration.
     */
    public boolean isTrustedCertificateValidationEnabled() {

        return trustedCertificateValidationEnabled;
    }

    /**
     * Check whether a certificate asserted through the X.509 request header matches a configured trusted
     * certificate entry, by both issuer DN and SHA-256 thumbprint.
     *
     * @param issuerDN         issuer DN of the certificate asserted through the X.509 request header.
     * @param sha256Thumbprint SHA-256 thumbprint of the certificate asserted through the X.509 request header.
     * @return true only if both values match a configured trusted certificate entry.
     */
    public boolean isTrustedCertificate(String issuerDN, String sha256Thumbprint) {

        if (trustedCertificates.isEmpty() || StringUtils.isBlank(issuerDN)
                || StringUtils.isBlank(sha256Thumbprint)) {
            return false;
        }
        String normalizedIssuerDN = normalizeIssuerDN(issuerDN);
        String normalizedThumbprint = normalizeThumbprint(sha256Thumbprint);
        for (TrustedCertificate trustedCertificate : trustedCertificates) {
            if (trustedCertificate.getIssuerDN().equals(normalizedIssuerDN)
                    && trustedCertificate.getSha256Thumbprint().equals(normalizedThumbprint)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Get the number of configured trusted certificate entries. Exposed for diagnostics only.
     *
     * @return number of trusted certificate entries that were parsed successfully.
     */
    public int getTrustedCertificateCount() {

        return trustedCertificates.size();
    }

    private void buildX509ServerConfiguration() {

        IdentityConfigParser configParser = IdentityConfigParser.getInstance();
        OMElement x509Elem = configParser.getConfigElement(CONFIG_ELEM_X509);

        if (x509Elem == null) {
            if (log.isDebugEnabled()) {
                log.debug("X509 Request header configuration is not enabled");
            }
            return;
        }

        // Read X509 Configurations.
        parseX509ServerConfigurations(x509Elem);
    }

    private void parseX509ServerConfigurations(OMElement x509Elem) {

        // Get the configured name of the X509Request header.
        OMElement requestHeaderName =
                x509Elem.getFirstChildWithName(getQNameWithIdentityNS(CONFIG_ELEM_X509_REQUEST_HEADER));
        if (requestHeaderName != null) {
            x509requestHeader = requestHeaderName.getText().trim();
        }

        OMElement requestHeaderEncodedElem =
                x509Elem.getFirstChildWithName(getQNameWithIdentityNS(CONFIG_ELEM_X509_REQUEST_HEADER_ENCODED));
        if (requestHeaderEncodedElem != null) {
            x509RequestHeaderEncoded = Boolean.parseBoolean(requestHeaderEncodedElem.getText().trim());
        }

        // Trusted certificate validation stays enabled unless this element is present and explicitly set to false.
        OMElement trustedCertValidationEnabledElem = x509Elem
                .getFirstChildWithName(getQNameWithIdentityNS(CONFIG_ELEM_X509_TRUSTED_CERTIFICATE_VALIDATION_ENABLED));
        if (trustedCertValidationEnabledElem != null) {
            trustedCertificateValidationEnabled =
                    Boolean.parseBoolean(trustedCertValidationEnabledElem.getText().trim());
        }

        parseTrustedCertificates(x509Elem);
    }

    /**
     * Parse the configured trusted certificate entries. Any entry missing either the issuer DN or the SHA-256
     * thumbprint is discarded, so a malformed or partially configured entry can never widen what is trusted.
     *
     * @param x509Elem the X509 configuration element.
     */
    private void parseTrustedCertificates(OMElement x509Elem) {

        OMElement trustedCertificatesElem =
                x509Elem.getFirstChildWithName(getQNameWithIdentityNS(CONFIG_ELEM_X509_TRUSTED_CERTIFICATES));
        if (trustedCertificatesElem == null) {
            return;
        }

        List<TrustedCertificate> parsedCertificates = new ArrayList<>();
        Iterator<?> trustedCertificateElements = trustedCertificatesElem
                .getChildrenWithName(getQNameWithIdentityNS(CONFIG_ELEM_X509_TRUSTED_CERTIFICATE));
        while (trustedCertificateElements.hasNext()) {
            OMElement trustedCertificateElem = (OMElement) trustedCertificateElements.next();
            OMElement issuerDNElem = trustedCertificateElem
                    .getFirstChildWithName(getQNameWithIdentityNS(CONFIG_ELEM_X509_TRUSTED_CERT_ISSUER_DN));
            OMElement thumbprintElem = trustedCertificateElem
                    .getFirstChildWithName(getQNameWithIdentityNS(CONFIG_ELEM_X509_TRUSTED_CERT_THUMBPRINT));

            String issuerDN = issuerDNElem == null ? null : issuerDNElem.getText();
            String thumbprint = thumbprintElem == null ? null : thumbprintElem.getText();

            if (StringUtils.isBlank(issuerDN) || StringUtils.isBlank(thumbprint)) {
                log.warn("Discarding an incomplete X509 trusted certificate configuration entry. Both "
                        + CONFIG_ELEM_X509_TRUSTED_CERT_ISSUER_DN + " and "
                        + CONFIG_ELEM_X509_TRUSTED_CERT_THUMBPRINT + " are required.");
                continue;
            }
            parsedCertificates.add(new TrustedCertificate(normalizeIssuerDN(issuerDN),
                    normalizeThumbprint(thumbprint)));
        }

        trustedCertificates = Collections.unmodifiableList(parsedCertificates);
        if (log.isDebugEnabled()) {
            log.debug("Parsed " + trustedCertificates.size() + " X509 trusted certificate configuration entries.");
        }
    }

    /**
     * Normalize an issuer DN so whitespace and letter case differences don't cause a spurious mismatch.
     *
     * @param issuerDN issuer DN to normalize.
     * @return normalized issuer DN.
     */
    private static String normalizeIssuerDN(String issuerDN) {

        return issuerDN.replaceAll("\\s+", "").toLowerCase();
    }

    /**
     * Normalize a SHA-256 thumbprint so that the common colon separated and whitespace separated hexadecimal
     * renderings, in either letter case, all compare equal.
     *
     * @param thumbprint thumbprint to normalize.
     * @return normalized thumbprint.
     */
    private static String normalizeThumbprint(String thumbprint) {

        return thumbprint.replaceAll("[\\s:]+", "").toLowerCase();
    }

    private QName getQNameWithIdentityNS(String localPart) {

        return new QName(IdentityCoreConstants.IDENTITY_DEFAULT_NAMESPACE, localPart);
    }

    /**
     * A certificate that is trusted when asserted through the X.509 request header, pinned by issuer DN and by the
     * SHA-256 thumbprint of the certificate itself. Both values are held in normalized form.
     */
    private static class TrustedCertificate {

        private final String issuerDN;
        private final String sha256Thumbprint;

        private TrustedCertificate(String issuerDN, String sha256Thumbprint) {

            this.issuerDN = issuerDN;
            this.sha256Thumbprint = sha256Thumbprint;
        }

        private String getIssuerDN() {

            return issuerDN;
        }

        private String getSha256Thumbprint() {

            return sha256Thumbprint;
        }
    }
}
