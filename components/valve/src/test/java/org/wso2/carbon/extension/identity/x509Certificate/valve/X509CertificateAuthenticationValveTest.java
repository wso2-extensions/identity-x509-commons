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
import org.apache.catalina.Valve;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.extension.identity.x509Certificate.valve.config.X509ServerConfiguration;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateFactory;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.servlet.ServletException;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;

@WithCarbonHome
public class X509CertificateAuthenticationValveTest {

    private static final String X509_REQUEST_HEADER = "X-SSL-CERT";
    private static final String DUMMY_CERTIFICATE = "-----BEGIN CERTIFICATE-----\tMIIDiDCCAnACCQDMyyUcmVh40DANBgkqhki" +
            "G9w0BAQsFADCBhTELMAkGA1UEBhMC\tc2wxEDAOBgNVBAgMB3dlc3Rlcm4xEDAOBgNVBAcMB2NvbG9tYm8xDTALBgNVBAoM\tBHdzbzI" +
            "xCzAJBgNVBAsMAmlzMRMwEQYDVQQDDAp3c28yaXMuY29tMSEwHwYJKoZI\thvcNAQkBFhJwaXJhdmVlbmFAd3NvMi5jb20wHhcNMTkwM" +
            "TE3MDQyMjE4WhcNMjAw\tMTE3MDQyMjE4WjCBhTELMAkGA1UEBhMCc2wxEDAOBgNVBAgMB3dlc3Rlcm4xEDAO\tBgNVBAcMB2NvbG9tY" +
            "m8xDTALBgNVBAoMBHdzbzIxCzAJBgNVBAsMAmlzMRMwEQYD\tVQQDDAp3c28yaXMuY29tMSEwHwYJKoZIhvcNAQkBFhJwaXJhdmVlbmF" +
            "Ad3NvMi5j\tb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDPAM8uk8/Pv+C8oOj8\tUOB7hn+FYBVyBlzvEJOmy+oBYbs" +
            "gpci9YlBv/kCZ9FU4ZmVCbjXJ9vpA1N54VSyk\txMa8LIG/YOLJhsHKq+5PygFfOKceo37wnh5aaf08CT+4JWkOj1I6sDQc7pySIzjW" +
            "\tCma9p+A/vzSPco+u0A0itcm3On0H72oOJDMWebApzelEx4leqitUNLoqvYU8JgEi\tIelXnyuLmoe1dcTCsu1guiF7TooFA+iPI/64" +
            "axMnH6P0QIKoKHXIOAefqjz3kmFX\tIxVZEFa6qKmfG9QGgeu1DJMU/BuTYRf0GoaxHJe/Qmr/dz/A537dJ/a44tanJVfU\tqT4zAgMB" +
            "AAEwDQYJKoZIhvcNAQELBQADggEBAJxlIv81kSgZ+pMgc4h8eBz628F3\tJa+t4P3+K/F8lUcTheyQ16QSXm/n0i4qPFn6TEb5UADAC6" +
            "dLvsA+8P/AymgmV2TS\t4nl8KJsuvLnDHsbE+y4EgWdhCBI6nhmgho2p2yFqFno7QkEWV2MA5VETI+KnAaq1\tK+8m6xVqOt2MgKNF4C" +
            "1MrgPDUFrxn2QF3CjaKp+pfxK2c0uDAJ2120AsQWZbMHq8\tR1avwudUwwlSBBzvh8t1xbd5ERiglzwfhU/K7G3riG0CijxAzeC6RYYx" +
            "E2Es+pJK\tmvY3G7zYqc4/3FCLfj9OLYC2puo84lBURu39Qgenkv0OvyKfZ4Iyp9Oq5sA=\t-----END CERTIFICATE-----";
    private static final String CERT_PEM_START = "[-]+(BEGIN CERTIFICATE)[-]+[\t]*[\n]*";
    private static final String CERT_PEM_END = "[-]+(END CERTIFICATE)[-]+";
    private static final Pattern PATTERN = Pattern.compile(CERT_PEM_START + "([^-]+)" + CERT_PEM_END);
    private static final String X509CERT_NAME = "X509";
    private static final String X_509_CERTIFICATE = "javax.servlet.request.X509Certificate";
    private static final String FAULTY_CERTIFICATE = "-----BEGIN CERTIFICATE-----\tbbbhityukAssu==-----END CERTIFICAT" +
            "E-----";

    private static final String ISSUER_DN = "CN=Test Root CA";
    private static final BigInteger TRUSTED_CERT_SERIAL_NUMBER = BigInteger.valueOf(4097);
    private static final String TRUSTED_CERT_SHA256_THUMBPRINT =
            "36226b9ade4e5b027cec91605c6e4e7d74c25d170bcbd1f64189b31887f08101";
    private static final String UNTRUSTED_CERT_SHA256_THUMBPRINT =
            "f44b673c71d5d04bbe3e84826fac20f41b869a1428f52d9e4d470762e185450f";
    private static final String TRUSTED_CERTIFICATE = "-----BEGIN CERTIFICATE-----\n" +
            "MIICnjCCAYYCAhABMA0GCSqGSIb3DQEBCwUAMBcxFTATBgNVBAMMDFRlc3QgUm9v\n"
            + "dCBDQTAgFw0yNjEyMTQwNjQ2NDJaGA8yMTI2MTEyMDA2NDY0MlowEDEOMAwGA1UE\n"
            + "AwwFYWRtaW4wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCWrJuHdJ3S\n"
            + "uVfI+sKmt0mR6nImaQTqxrRwDctxWc29nzYc2iu32LJxMvrF7+a7QKnue5yaVa1z\n"
            + "93foR3SQbXb0QHqZRN42w1FbMNu3wr+IR6opxwt+KtEBc3voCskRVzrsC92nduT+\n"
            + "VuUieTg78ZE4XPNlKiYURbiQWbYqXb7h7/Zq3tngTRNTa4+wxqm5NLnkm1dhNGqc\n"
            + "CfmCSSMlTjDiQe7rFfhT383Hd67VfK+YxKC6uvNqGtcbOuyt1Lkt6XICCfAvPhvq\n"
            + "nK7+UgoIG1x+fbnlUxjUamSfvstcbre5yelMqjvLj099rmEJrhhkKqtSn0hfbGVb\n"
            + "71InIRg0mzBRAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAEZ0Ve7TunI94XVCztg4\n"
            + "cU9iOo10lD+0pTDtIyM0BXvLPpb63JgsK4XaZVVJMOmeuCkvfh31Kvza37O7eH3E\n"
            + "ojmDhW/NgqLPmrt+9EPgIQC8IKskTpq3xce9mNfue5c+I0VvfvKTIGDx8LJYk7uD\n"
            + "Bj6T2vzSwTzb8B8mW6z4j8skmaGWg4GNje5/vfl29eKbDn6wj0+Y8fyGRLIiDY1f\n"
            + "he8EO0+YkzVziKTEkRfTxo2qDCGVPzcxwpXGuSkQQHBxZw4E002VFOIvioNK+gyF\n"
            + "eah8W9iEf/Y51SDi5uLN9ldkDSliQmN2DFBcjNmWZuWRtD3Cr58SzF4OGcCwVkpf\n"
            + "Yh4=\n"
            + "-----END CERTIFICATE-----";
    private static final String UNTRUSTED_CERTIFICATE = "-----BEGIN CERTIFICATE-----\n" +
            "MIICnjCCAYYCAiABMA0GCSqGSIb3DQEBCwUAMBcxFTATBgNVBAMMDFRlc3QgUm9v\n"
            + "dCBDQTAgFw0yNjEyMTQwNjQ2NDJaGA8yMTI2MTEyMDA2NDY0MlowEDEOMAwGA1UE\n"
            + "AwwFYWRtaW4wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDlC2jJ4HRx\n"
            + "2ms5mW+2Sv+7w1CKOBTlkXAD69vpvc8Yx2WsTq+cTnO4VC4K7ouzNJLpklsIgLlJ\n"
            + "A8adr4k9VvJfmGouxH0i8LSbWMbflUoPZ+0An30ACVuc/S++Fgfu+KBJnxGD/5Fa\n"
            + "wVvvP5TNY/FUJSeCJFdYfdgcMznXFxchqVpmPyxVtoI2jDEBITHf+kc1u+irmg7u\n"
            + "SgUU19VGR1C2YKM6b2Y/Sn86O16CiUW2hSbKmtKbzWt4m1+/Oh+L2QF678IWEwBW\n"
            + "Ni7U14gmmfV9Q3XBFZE8ADi/0YYqMim5WX38N7MUJscqfn1uwwcpS2O45iatS/Zm\n"
            + "fp8Tmz+Wo59HAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAD4XjjiM4aIw7VKsJFNF\n"
            + "CNQ65ewShsVn5dPBJumfY29Zc3OV9vSwxFpT6k/8Ci3W4nymNaxV3BSyjtRG5KR3\n"
            + "NHOXNS1gUq9EO9YjaClzyYCvlZ6CcOivaw8RWySdrSSMkif8ZdeCrAb6iN7IG7XC\n"
            + "Qk7L5Hn1lUeSY/aB4AuQal+8D5MezdUQ2F0bUSPMw99ao9Vkkve9VtY9RFJ49eFl\n"
            + "HdSf4kC0mdfYHcyhUTw/KPuFw0aR91OYAN62njtGayNA51BqqA8Z410VxtQy/gO4\n"
            + "jo93cp15HfN/uw1BzuNcxgAGavteAr1Xu/9rGdAtVwwXDiqAV5JhI6+02BaiUEpG\n"
            + "l9M=\n"
            + "-----END CERTIFICATE-----";

    Request request;
    Response response;
    private Valve valve;

    private X509CertificateAuthenticationValve x509CertificateAuthenticationValve;
    private X509ServerConfiguration x509ServerConfiguration;
    MockedStatic<X509ServerConfiguration> x509ServerConfigurationMockedStatic;

    @BeforeMethod
    public void setUp() throws Exception {

        x509CertificateAuthenticationValve = new X509CertificateAuthenticationValve();
        request = mock(Request.class);
        response = mock(Response.class);
        valve = mock(Valve.class);
        x509ServerConfiguration = mock(X509ServerConfiguration.class);
        x509ServerConfigurationMockedStatic = mockStatic(X509ServerConfiguration.class);

        x509ServerConfigurationMockedStatic.when(X509ServerConfiguration::getInstance)
                .thenReturn(x509ServerConfiguration);
        when(x509ServerConfiguration.getX509requestHeader()).thenReturn(X509_REQUEST_HEADER);
        // Mirror the production default so a test only differs from shipped behaviour where it says it does.
        when(x509ServerConfiguration.isTrustedCertificateValidationEnabled()).thenReturn(true);
    }

    @AfterMethod
    public void tearDown() {

        x509ServerConfigurationMockedStatic.close();
    }

    @Test
    public void testInvoke() throws Exception {

        setCertificate();
        invokeX509AuthenticationValve();
        assertNotNull(request.getAttribute(X_509_CERTIFICATE), "Error occurred in setting X509 Certificate");
    }

    private void setCertificate() throws CertificateException {

        when(request.getHeader(X509_REQUEST_HEADER)).thenReturn(DUMMY_CERTIFICATE);
        Matcher matcher = PATTERN.matcher(DUMMY_CERTIFICATE);
        X509Certificate certificate = null;
        if (matcher.matches()) {
            String pemCertBody = DUMMY_CERTIFICATE.replaceAll(CERT_PEM_START, "").replaceAll(CERT_PEM_END, "");
            byte[] certificateData = Base64.decode(pemCertBody);

            certificate = (X509Certificate) CertificateFactory.getInstance(X509CERT_NAME)
                    .generateCertificate(new ByteArrayInputStream(certificateData));
            X509Certificate[] certificates = new X509Certificate[]{certificate};
            request.setAttribute(X_509_CERTIFICATE, certificates);
            when(request.getAttribute(X_509_CERTIFICATE)).thenReturn(certificates);
        }
    }

    @Test
    public void testInvokeForException() {

        when(request.getHeader(X509_REQUEST_HEADER)).thenReturn(FAULTY_CERTIFICATE);
        Matcher matcher = PATTERN.matcher(FAULTY_CERTIFICATE);

        if (matcher.matches()) {
            String pemCertBody = FAULTY_CERTIFICATE.replaceAll(CERT_PEM_START, "").replaceAll(CERT_PEM_END, "");
            byte[] certificateData = Base64.decode(pemCertBody);
            try {
                X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance(X509CERT_NAME)
                        .generateCertificate(new ByteArrayInputStream(certificateData));
            } catch (CertificateException e) {
                assertTrue(e.getMessage().equals("Could not parse certificate: java.io.IOException: Empty input"),
                        "This is a valid pem format of certificate");
            }
        }
    }

    @DataProvider(name = "provideHeaderCertificates")
    public Object[][] provideHeaderCertificates() {

        return new Object[][]{
                {TRUSTED_CERTIFICATE, TRUSTED_CERT_SHA256_THUMBPRINT},
                {UNTRUSTED_CERTIFICATE, UNTRUSTED_CERT_SHA256_THUMBPRINT}
        };
    }

    /**
     * With validation on and an empty allow list, no header certificate is honoured and the allow list is
     * consulted.
     */
    @Test(dataProvider = "provideHeaderCertificates")
    public void testHeaderCertificateIsRejectedWhenValidationIsEnabledAndAllowListIsEmpty(String pemCertificate,
                                                                                          String thumbprint)
            throws Exception {

        // The fixture itself must be a certificate the valve can parse, otherwise this test would pass vacuously.
        X509Certificate parsedCertificate = parseCertificate(pemCertificate);
        assertNotNull(parsedCertificate, "The certificate fixture must be parseable.");
        assertEquals(parsedCertificate.getIssuerDN().getName(), ISSUER_DN,
                "Both certificate fixtures must report the same issuer DN.");

        // An empty allow list is what isTrustedCertificate() returning false for every input models here.
        when(x509ServerConfiguration.isTrustedCertificateValidationEnabled()).thenReturn(true);
        when(request.getHeader(X509_REQUEST_HEADER)).thenReturn(pemCertificate);

        invokeX509AuthenticationValve();

        verify(request, never()).setAttribute(eq(X_509_CERTIFICATE), any());
        verify(x509ServerConfiguration).isTrustedCertificate(ISSUER_DN, thumbprint);
    }

    /**
     * With validation switched off, the header certificate is honoured and no thumbprint check is performed.
     */
    @Test(dataProvider = "provideHeaderCertificates")
    public void testHeaderCertificateIsHonouredWithNoThumbprintCheckWhenValidationIsDisabled(String pemCertificate,
                                                                                             String thumbprint)
            throws Exception {

        when(x509ServerConfiguration.isTrustedCertificateValidationEnabled()).thenReturn(false);
        when(request.getHeader(X509_REQUEST_HEADER)).thenReturn(pemCertificate);

        invokeX509AuthenticationValve();

        ArgumentCaptor<Object> attributeCaptor = ArgumentCaptor.forClass(Object.class);
        verify(request).setAttribute(eq(X_509_CERTIFICATE), attributeCaptor.capture());
        X509Certificate[] certificates = (X509Certificate[]) attributeCaptor.getValue();
        assertEquals(certificates.length, 1, "The header asserted certificate must be honoured as is.");
        assertEquals(certificates[0].getIssuerDN().getName(), ISSUER_DN,
                "Exactly the certificate carried in the header must be the one set on the request.");
        verify(x509ServerConfiguration, never()).isTrustedCertificate(any(), any());
    }

    /**
     * With validation on and this exact certificate pinned by issuer DN and SHA-256 thumbprint, the
     * certificate asserted through the request header is honoured.
     */
    @Test
    public void testPinnedHeaderCertificateIsHonouredWhenValidationIsEnabled() throws Exception {

        when(x509ServerConfiguration.isTrustedCertificateValidationEnabled()).thenReturn(true);
        when(x509ServerConfiguration.isTrustedCertificate(ISSUER_DN, TRUSTED_CERT_SHA256_THUMBPRINT))
                .thenReturn(true);
        when(request.getHeader(X509_REQUEST_HEADER)).thenReturn(TRUSTED_CERTIFICATE);

        invokeX509AuthenticationValve();

        ArgumentCaptor<Object> attributeCaptor = ArgumentCaptor.forClass(Object.class);
        verify(request).setAttribute(eq(X_509_CERTIFICATE), attributeCaptor.capture());
        X509Certificate[] certificates = (X509Certificate[]) attributeCaptor.getValue();
        assertEquals(certificates.length, 1, "Exactly the header asserted certificate must be set.");
        assertEquals(certificates[0].getSerialNumber(), TRUSTED_CERT_SERIAL_NUMBER,
                "The pinned certificate must be the one set on the request.");
    }

    /**
     * A certificate with the same issuer DN as the pinned one but a different thumbprint must not be honoured.
     */
    @Test
    public void testUnpinnedHeaderCertificateWithSameIssuerDnIsRejected() throws Exception {

        when(x509ServerConfiguration.isTrustedCertificateValidationEnabled()).thenReturn(true);
        when(x509ServerConfiguration.isTrustedCertificate(ISSUER_DN, TRUSTED_CERT_SHA256_THUMBPRINT))
                .thenReturn(true);
        when(request.getHeader(X509_REQUEST_HEADER)).thenReturn(UNTRUSTED_CERTIFICATE);

        invokeX509AuthenticationValve();

        verify(request, never()).setAttribute(eq(X_509_CERTIFICATE), any());
        // Confirms the rejection was keyed on the certificate's own thumbprint, not a parse/DN failure.
        verify(x509ServerConfiguration).isTrustedCertificate(ISSUER_DN, UNTRUSTED_CERT_SHA256_THUMBPRINT);
    }

    private X509Certificate parseCertificate(String pemCertificate) throws CertificateException {

        String pemCertBody = pemCertificate.replaceAll(CERT_PEM_START, "").replaceAll(CERT_PEM_END, "");
        return (X509Certificate) CertificateFactory.getInstance(X509CERT_NAME)
                .generateCertificate(new ByteArrayInputStream(Base64.decode(pemCertBody)));
    }

    private void invokeX509AuthenticationValve() throws IOException, ServletException {

        doNothing().when(valve).invoke(request, response);
        x509CertificateAuthenticationValve.setNext(valve);
        x509CertificateAuthenticationValve.invoke(request, response);
    }
}
