/*
 * Copyright (c) 2019, WSO2 Inc. (http://www.wso2.org) All Rights Reserved.
 *
 * WSO2 Inc. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.extension.identity.x509Certificate.valve.config;

import org.apache.axiom.om.OMElement;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.core.util.IdentityConfigParser;
import org.wso2.carbon.identity.core.util.IdentityCoreConstants;

import java.lang.reflect.Constructor;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import javax.xml.namespace.QName;

import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;

public class X509ServerConfigurationTest {

    private static final String CONFIG_ELEM_X509 = "X509";
    private static final String CONFIG_ELEM_X509_REQUEST_HEADER = "X509RequestHeaderName";
    private static final String CONFIG_ELEM_X509_TRUSTED_CERTIFICATE_VALIDATION_ENABLED =
            "TrustedCertificateValidationEnabled";
    private static final String CONFIG_ELEM_X509_TRUSTED_CERTIFICATES = "TrustedCertificates";
    private static final String CONFIG_ELEM_X509_TRUSTED_CERTIFICATE = "TrustedCertificate";
    private static final String CONFIG_ELEM_X509_TRUSTED_CERT_ISSUER_DN = "IssuerDN";
    private static final String CONFIG_ELEM_X509_TRUSTED_CERT_THUMBPRINT = "SHA256Thumbprint";

    private static final String ISSUER_DN = "CN=Test Root CA";
    private static final String TRUSTED_CERT_SHA256_THUMBPRINT =
            "36226b9ade4e5b027cec91605c6e4e7d74c25d170bcbd1f64189b31887f08101";
    private static final String UNTRUSTED_CERT_SHA256_THUMBPRINT =
            "f44b673c71d5d04bbe3e84826fac20f41b869a1428f52d9e4d470762e185450f";

    @Mock
    IdentityConfigParser configParser;

    @Mock
    OMElement x509ConfigElement;

    @DataProvider(name = "provideDataForTestGetInstance")
    public Object[][] provideDataForTestGetInstance() {

        return new Object[][]{
                {x509ConfigElement}, {null}
        };
    }

    @BeforeClass
    public void setUp() {

        configParser = mock(IdentityConfigParser.class);
        x509ConfigElement = mock(OMElement.class);
    }

    @Test(dataProvider = "provideDataForTestGetInstance")
    public void testGetInstance(Object x509ConfigElement) {

        try (MockedStatic<IdentityConfigParser> identityConfigParser = mockStatic(IdentityConfigParser.class)) {
            identityConfigParser.when(IdentityConfigParser::getInstance).thenReturn(configParser);
            when(configParser.getConfigElement(eq("X509"))).thenReturn((OMElement) x509ConfigElement);
            assertNotNull(X509ServerConfiguration.getInstance());
        }
    }

    @DataProvider(name = "provideDefaultConfigurations")
    public Object[][] provideDefaultConfigurations() {

        // No X509 element at all in identity.xml.
        OMElement noX509Element = null;
        // An X509 element that only carries the pre-existing sub elements, so no opt out is expressed.
        OMElement legacyX509Element = mockX509Element(null, null);
        OMElement requestHeaderNameElement = mockElementWithText("X-SSL-CERT");
        when(legacyX509Element.getFirstChildWithName(identityQName(CONFIG_ELEM_X509_REQUEST_HEADER)))
                .thenReturn(requestHeaderNameElement);

        return new Object[][]{
                {noX509Element}, {legacyX509Element}
        };
    }

    /**
     * With the default configuration, validation is on and the empty allow list means a header certificate is
     * never trusted.
     */
    @Test(dataProvider = "provideDefaultConfigurations")
    public void testTrustedCertificateValidationIsEnabledByDefault(Object x509Element) throws Exception {

        X509ServerConfiguration configuration = buildConfiguration((OMElement) x509Element);

        assertTrue(configuration.isTrustedCertificateValidationEnabled(),
                "Trusted certificate validation must stay enabled unless it is explicitly disabled.");
        assertEquals(configuration.getTrustedCertificateCount(), 0,
                "No certificate may be trusted for the request header path by default.");
        assertFalse(configuration.isTrustedCertificate(ISSUER_DN, TRUSTED_CERT_SHA256_THUMBPRINT),
                "A certificate must not be trusted for the request header path by default.");
        assertFalse(configuration.isTrustedCertificate(ISSUER_DN, UNTRUSTED_CERT_SHA256_THUMBPRINT),
                "Any other certificate must not be trusted for the request header path by default.");
    }

    /**
     * Validation is only switched off by an explicit false, and it does not change what the allow list itself
     * trusts. Only the valve acts on this flag.
     */
    @Test
    public void testTrustedCertificateValidationIsDisabledOnlyWhenExplicitlyConfiguredFalse() throws Exception {

        X509ServerConfiguration configuration = buildConfiguration(mockX509Element("false", null));

        assertFalse(configuration.isTrustedCertificateValidationEnabled(),
                "An explicit false must switch trusted certificate validation off.");
        assertFalse(configuration.isTrustedCertificate(ISSUER_DN, TRUSTED_CERT_SHA256_THUMBPRINT),
                "Switching validation off must not retroactively make an unpinned certificate trusted.");
    }

    /**
     * With validation on and a certificate pinned by issuer DN + thumbprint, only that exact
     * certificate is trusted.
     */
    @Test
    public void testOnlyThePinnedCertificateIsTrustedWhenValidationIsEnabled() throws Exception {

        X509ServerConfiguration configuration = buildConfiguration(mockX509Element("true", Collections.singletonList(
                mockTrustedCertificateElement(ISSUER_DN, TRUSTED_CERT_SHA256_THUMBPRINT))));

        assertTrue(configuration.isTrustedCertificateValidationEnabled(),
                "Trusted certificate validation must be enabled when it is explicitly configured as true.");
        assertEquals(configuration.getTrustedCertificateCount(), 1,
                "The single well formed trusted certificate entry must be parsed.");
        assertTrue(configuration.isTrustedCertificate(ISSUER_DN, TRUSTED_CERT_SHA256_THUMBPRINT),
                "The pinned certificate must be trusted.");
        assertFalse(configuration.isTrustedCertificate(ISSUER_DN, UNTRUSTED_CERT_SHA256_THUMBPRINT),
                "A certificate with the same issuer DN but a different thumbprint must not be trusted.");
        assertFalse(configuration.isTrustedCertificate("CN=Another Root CA", TRUSTED_CERT_SHA256_THUMBPRINT),
                "A certificate with a different issuer DN must not be trusted.");
        assertFalse(configuration.isTrustedCertificate(ISSUER_DN, null),
                "A missing thumbprint must never match a configured entry.");
        assertFalse(configuration.isTrustedCertificate(null, TRUSTED_CERT_SHA256_THUMBPRINT),
                "A missing issuer DN must never match a configured entry.");
        assertTrue(configuration.isTrustedCertificate("cn=test root ca",
                        TRUSTED_CERT_SHA256_THUMBPRINT.toUpperCase()),
                "Letter case and whitespace differences must not cause a spurious mismatch.");
    }

    @DataProvider(name = "provideMalformedTrustedCertificateConfigurations")
    public Object[][] provideMalformedTrustedCertificateConfigurations() {

        return new Object[][]{
                // The SHA256Thumbprint element is absent altogether.
                {mockTrustedCertificateElement(ISSUER_DN, null)},
                // The SHA256Thumbprint element is present but empty, which is how an unfilled template renders.
                {mockTrustedCertificateElement(ISSUER_DN, "")},
                {mockTrustedCertificateElement(ISSUER_DN, "   ")},
                // The IssuerDN element is the missing one.
                {mockTrustedCertificateElement(null, TRUSTED_CERT_SHA256_THUMBPRINT)},
        };
    }

    /**
     * An incomplete trusted certificate entry is discarded while the configuration is parsed. It must
     * never degrade into an issuer DN only match or any other wildcard that is more permissive than the default.
     */
    @Test(dataProvider = "provideMalformedTrustedCertificateConfigurations")
    public void testIncompleteTrustedCertificateEntryIsDiscarded(Object trustedCertificateElement) throws Exception {

        X509ServerConfiguration configuration = buildConfiguration(mockX509Element("true",
                Collections.singletonList((OMElement) trustedCertificateElement)));

        assertTrue(configuration.isTrustedCertificateValidationEnabled(),
                "Validation is still on, so only the discarded entry can explain an empty allow list.");
        assertEquals(configuration.getTrustedCertificateCount(), 0,
                "An incomplete trusted certificate entry must be discarded while parsing.");
        assertFalse(configuration.isTrustedCertificate(ISSUER_DN, TRUSTED_CERT_SHA256_THUMBPRINT),
                "A discarded entry must not trust a certificate that merely shares its issuer DN.");
        assertFalse(configuration.isTrustedCertificate(ISSUER_DN, UNTRUSTED_CERT_SHA256_THUMBPRINT),
                "A discarded entry must not act as a wildcard for another certificate.");
    }

    /**
     * One malformed entry must not take the well formed entries alongside it down, and must not
     * widen what those entries trust either.
     */
    @Test
    public void testIncompleteEntryDoesNotAffectWellFormedEntries() throws Exception {

        X509ServerConfiguration configuration = buildConfiguration(mockX509Element("true", Arrays.asList(
                mockTrustedCertificateElement("CN=Incomplete Root CA", null),
                mockTrustedCertificateElement(ISSUER_DN, TRUSTED_CERT_SHA256_THUMBPRINT))));

        assertEquals(configuration.getTrustedCertificateCount(), 1,
                "Only the well formed trusted certificate entry must be kept.");
        assertTrue(configuration.isTrustedCertificate(ISSUER_DN, TRUSTED_CERT_SHA256_THUMBPRINT),
                "The well formed entry must still be honoured.");
        assertFalse(configuration.isTrustedCertificate("CN=Incomplete Root CA", UNTRUSTED_CERT_SHA256_THUMBPRINT),
                "The discarded entry must not trust anything.");
    }

    /**
     * Build a configuration instance by parsing the given X509 element, via reflection since getInstance() can
     * only ever parse one configuration per JVM.
     *
     * @param x509Element the X509 configuration element, or null when identity.xml carries no X509 element.
     * @return a configuration instance built from that element.
     */
    private X509ServerConfiguration buildConfiguration(OMElement x509Element) throws Exception {

        IdentityConfigParser parser = mock(IdentityConfigParser.class);
        when(parser.getConfigElement(eq(CONFIG_ELEM_X509))).thenReturn(x509Element);
        try (MockedStatic<IdentityConfigParser> identityConfigParser = mockStatic(IdentityConfigParser.class)) {
            identityConfigParser.when(IdentityConfigParser::getInstance).thenReturn(parser);
            Constructor<X509ServerConfiguration> constructor = X509ServerConfiguration.class.getDeclaredConstructor();
            constructor.setAccessible(true);
            return constructor.newInstance();
        }
    }

    private OMElement mockX509Element(String trustedCertificateValidationEnabled,
                                      List<OMElement> trustedCertificateElements) {

        OMElement x509Element = mock(OMElement.class);
        if (trustedCertificateValidationEnabled != null) {
            OMElement validationEnabledElement = mockElementWithText(trustedCertificateValidationEnabled);
            when(x509Element.getFirstChildWithName(
                    identityQName(CONFIG_ELEM_X509_TRUSTED_CERTIFICATE_VALIDATION_ENABLED)))
                    .thenReturn(validationEnabledElement);
        }
        if (trustedCertificateElements != null) {
            OMElement trustedCertificatesElement = mock(OMElement.class);
            List<OMElement> entries = new ArrayList<>(trustedCertificateElements);
            when(trustedCertificatesElement.getChildrenWithName(
                    identityQName(CONFIG_ELEM_X509_TRUSTED_CERTIFICATE)))
                    .thenAnswer(invocation -> entries.iterator());
            when(x509Element.getFirstChildWithName(identityQName(CONFIG_ELEM_X509_TRUSTED_CERTIFICATES)))
                    .thenReturn(trustedCertificatesElement);
        }
        return x509Element;
    }

    private OMElement mockTrustedCertificateElement(String issuerDN, String sha256Thumbprint) {

        OMElement trustedCertificateElement = mock(OMElement.class);
        if (issuerDN != null) {
            OMElement issuerDNElement = mockElementWithText(issuerDN);
            when(trustedCertificateElement.getFirstChildWithName(
                    identityQName(CONFIG_ELEM_X509_TRUSTED_CERT_ISSUER_DN)))
                    .thenReturn(issuerDNElement);
        }
        if (sha256Thumbprint != null) {
            OMElement thumbprintElement = mockElementWithText(sha256Thumbprint);
            when(trustedCertificateElement.getFirstChildWithName(
                    identityQName(CONFIG_ELEM_X509_TRUSTED_CERT_THUMBPRINT)))
                    .thenReturn(thumbprintElement);
        }
        return trustedCertificateElement;
    }

    private OMElement mockElementWithText(String text) {

        OMElement element = mock(OMElement.class);
        when(element.getText()).thenReturn(text);
        return element;
    }

    private QName identityQName(String localPart) {

        return new QName(IdentityCoreConstants.IDENTITY_DEFAULT_NAMESPACE, localPart);
    }
}
