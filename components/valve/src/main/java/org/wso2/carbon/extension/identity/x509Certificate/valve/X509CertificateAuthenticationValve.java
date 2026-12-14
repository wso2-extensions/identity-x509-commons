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

package org.wso2.carbon.extension.identity.x509Certificate.valve;

import org.apache.axiom.om.util.Base64;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.extension.identity.x509Certificate.valve.config.X509ServerConfiguration;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.servlet.ServletException;

/**
 * Valve for extracting the X509Certificate passed as a request header through SSL termination and
 * passing it as a request attribute.
 */
public class X509CertificateAuthenticationValve extends ValveBase {

    private static final String X509CERT_NAME = "X509";
    private static final String CERT_PEM_START = "[-]+(BEGIN CERTIFICATE)[-]+[\t]*[\n]*";
    private static final String CERT_PEM_END = "[-]+(END CERTIFICATE)[-]+";
    private static final Pattern PATTERN = Pattern.compile(CERT_PEM_START + "([^-]+)" + CERT_PEM_END);
    private static final String X509_HEADER_NAME = "javax.servlet.request.X509Certificate";
    private static final String SHA_256 = "SHA-256";
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();
    private X509ServerConfiguration config = null;

    private static final Log log = LogFactory.getLog(X509CertificateAuthenticationValve.class);

    @Override
    public void invoke(Request request, Response response) throws IOException, ServletException {

        extractAndSetX509certificate(request);
        getNext().invoke(request, response);
    }

    /**
     * Sets X509Certificate[] as an attribute in the request.
     *
     * @param request
     */
    private void extractAndSetX509certificate(Request request) {

        if (request.getAttribute(X509_HEADER_NAME) == null) {

            X509Certificate certificate = getCertificate(request);
            if (certificate != null) {
                X509Certificate[] certificates = new X509Certificate[]{certificate};
                request.setAttribute(X509_HEADER_NAME, certificates);

                if (log.isDebugEnabled()) {
                    log.debug("X509certificate is set as an attribute in the request");
                }
            }
        }
    }

    /**
     * Returns the X509Certificate extracted from the request header, only if it is explicitly trusted.
     *
     * @param request
     * @return X509Certificate
     */
    private X509Certificate getCertificate(Request request) {

        X509Certificate certificate = null;
        String pemCert = request.getHeader(getX509RequestHeaderName());
        if (StringUtils.isNotEmpty(pemCert)) {
            pemCert = getDecodedCertificate(pemCert);
            Matcher matcher = PATTERN.matcher(pemCert);
            if (matcher.matches()) {
                String pemCertBody = pemCert.replaceAll(CERT_PEM_START, "").replaceAll(CERT_PEM_END, "");

                byte[] certificateData = Base64.decode(pemCertBody);
                try {
                    CertificateFactory cf = CertificateFactory.getInstance(X509CERT_NAME);
                    certificate = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certificateData));
                } catch (CertificateException e) {
                    log.error("Error occurred in generating certificate: " + request.getRequestURI(), e);
                }
            }
        }
        if (certificate == null) {
            return null;
        }
        // A certificate carried in a request header is only honoured when it passes trusted certificate validation.
        if (!isHeaderCertificateTrusted(certificate)) {
            return null;
        }
        return certificate;
    }

    /**
     * Decide whether to trust a certificate received through the X.509 request header.
     * If trusted-certificate validation is switched off, every such certificate is trusted.
     * Otherwise, it is trusted only if it matches a pinned issuer DN and SHA-256 thumbprint.
     *
     * @param certificate certificate parsed from the X.509 request header.
     * @return true if the certificate should be trusted for the request header path.
     */
    private boolean isHeaderCertificateTrusted(X509Certificate certificate) {

        X509ServerConfiguration serverConfiguration = X509ServerConfiguration.getInstance();
        // Nothing needs to be computed or matched when trusted certificate validation itself is switched off.
        if (!serverConfiguration.isTrustedCertificateValidationEnabled()) {
            return true;
        }

        String thumbprint;
        try {
            thumbprint = calculateSha256Thumbprint(certificate);
        } catch (CertificateEncodingException | NoSuchAlgorithmException e) {
            log.error("Error occurred while calculating the SHA-256 thumbprint of the certificate with serial "
                    + "number: " + certificate.getSerialNumber() + " asserted through the request header. The "
                    + "certificate will not be honoured.", e);
            return false;
        }

        if (!serverConfiguration.isTrustedCertificate(certificate.getIssuerDN().getName(), thumbprint)) {
            log.warn("The certificate with serial number: " + certificate.getSerialNumber() + " and SHA-256 "
                    + "thumbprint: " + thumbprint + " asserted through the request header does not match any of the "
                    + serverConfiguration.getTrustedCertificateCount() + " configured trusted certificates. The "
                    + "certificate will not be honoured.");
            return false;
        }

        if (log.isDebugEnabled()) {
            log.debug("The certificate with serial number: " + certificate.getSerialNumber() + " asserted through "
                    + "the request header matches a configured trusted certificate.");
        }
        return true;
    }

    /**
     * Calculate the SHA-256 thumbprint of the certificate itself, as lower case hexadecimal.
     *
     * @param certificate certificate to fingerprint.
     * @return lower case hexadecimal SHA-256 thumbprint.
     * @throws CertificateEncodingException if the certificate cannot be encoded.
     * @throws NoSuchAlgorithmException     if SHA-256 is unavailable.
     */
    private String calculateSha256Thumbprint(X509Certificate certificate)
            throws CertificateEncodingException, NoSuchAlgorithmException {

        byte[] digest = MessageDigest.getInstance(SHA_256).digest(certificate.getEncoded());
        char[] hex = new char[digest.length * 2];
        for (int i = 0; i < digest.length; i++) {
            int unsignedByte = digest[i] & 0xFF;
            hex[i * 2] = HEX_CHARS[unsignedByte >>> 4];
            hex[i * 2 + 1] = HEX_CHARS[unsignedByte & 0x0F];
        }
        return new String(hex);
    }

    /**
     * Decode the certificate based on the value of the x509RequestHeaderEncoded configuration.
     *
     * @param pemCert PEM formatted URL-encoded certificate.
     * @return Decoded certificate if x509RequestHeaderEncoded is true, else return the original certificate.
     */
    private String getDecodedCertificate(String pemCert) {

        String decodedCert = pemCert;
        if (X509ServerConfiguration.getInstance().isX509RequestHeaderEncoded()) {
            try {
                decodedCert = URLDecoder.decode(pemCert, StandardCharsets.UTF_8).trim();
            } catch (IllegalArgumentException e) {
                log.error("Error occurred while decoding the certificate", e);
            }
        }
        return decodedCert;
    }

    /**
     * Get the name of X509Certificate request header.
     *
     * @return header name
     */
    private String getX509RequestHeaderName() {

        config = X509ServerConfiguration.getInstance();
        return config.getX509requestHeader();
    }
}
