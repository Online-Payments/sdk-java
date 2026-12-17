package com.onlinepayments.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.stream.Stream;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import com.onlinepayments.DefaultCommunicator;
import com.onlinepayments.communication.Connection;
import com.onlinepayments.communication.MetadataProvider;
import com.onlinepayments.communication.RequestHeader;
import com.onlinepayments.communication.RequestParam;
import com.onlinepayments.json.Marshaller;

/**
 * The platform signs the percent-decoded path and query (decoded once). An encoded forward slash ({@code %2F} /
 * {@code %2f}) stays encoded, {@code +} stays {@code +}, and the query parameters keep the order in which they are sent.
 */
class V1HmacCanonicalizationTest {

    private static final String DATE = "Mon, 07 Jul 2014 12:12:40 GMT";

    private final V1HmacAuthenticator authenticator = new V1HmacAuthenticator("apiKeyId", "secretApiKey");

    static Stream<Arguments> resources() {
        return Stream.of(
                // wire path and query, expected resource in the data to sign
                Arguments.of("/v2/m/products?locale=a_b", "/v2/m/products?locale=a_b"),
                Arguments.of("/v2/m/products?locale=en%20GB", "/v2/m/products?locale=en GB"),
                Arguments.of("/v2/m/products?locale=en+GB", "/v2/m/products?locale=en+GB"),
                Arguments.of("/v2/m/products?locale=a%26b", "/v2/m/products?locale=a&b"),
                Arguments.of("/v2/m/products?locale=a%3Db", "/v2/m/products?locale=a=b"),
                Arguments.of("/v2/m/products?locale=a%23b", "/v2/m/products?locale=a#b"),
                Arguments.of("/v2/m/products?locale=a%3Fb", "/v2/m/products?locale=a?b"),
                Arguments.of("/v2/m/products?locale=a%2Bb", "/v2/m/products?locale=a+b"),
                Arguments.of("/v2/m/products?locale=%C3%A9", "/v2/m/products?locale=é"),
                Arguments.of("/v2/m/products?locale=%c3%a9", "/v2/m/products?locale=é"),
                Arguments.of("/v2/m/products?locale=%C3%a9", "/v2/m/products?locale=é"),
                Arguments.of("/v2/m/products?locale=%F0%9F%98%80", "/v2/m/products?locale=😀"),
                Arguments.of("/v2/m/products?locale=100%25", "/v2/m/products?locale=100%"),
                Arguments.of("/v2/m/products?locale=%2541", "/v2/m/products?locale=%41"),
                Arguments.of("/v2/m/products?locale=%7E", "/v2/m/products?locale=~"),
                Arguments.of("/v2/m/products?locale=%41", "/v2/m/products?locale=A"),
                Arguments.of("/v2/m/products?locale=a%2Fb", "/v2/m/products?locale=a%2Fb"),
                Arguments.of("/v2/m/products?locale=a%2fb", "/v2/m/products?locale=a%2fb"),
                Arguments.of("/v2/m/products?locale=a&x%20y=1", "/v2/m/products?locale=a&x y=1"),
                Arguments.of("/v2/m/products?locale=x&countryCode=NL", "/v2/m/products?locale=x&countryCode=NL"),
                Arguments.of("/v2/m/payments/a%20b", "/v2/m/payments/a b"),
                Arguments.of("/v2/m/payments/%C3%A9", "/v2/m/payments/é"),
                Arguments.of("/v2/1/tokens/2", "/v2/1/tokens/2")
        );
    }

    @ParameterizedTest(name = "{0} is signed as {1}")
    @MethodSource("resources")
    void shouldSignThePercentDecodedResource(String wire, String expectedResource) throws GeneralSecurityException {
        String authorization = authenticator.getAuthorization(
                "GET", URI.create("http://localhost:8080" + wire), Collections.singletonList(new RequestHeader("Date", DATE)));

        assertEquals("GCS v1HMAC:apiKeyId:" + sign(DATE, "", expectedResource), authorization);
    }

    @Test
    void shouldLeaveInvalidPercentSequencesUntouched() {
        // Tested on the component itself, because java.net.URI refuses to parse an invalid escape like %zz.
        assertEquals("locale=a%zzb", V1HmacAuthenticator.canonicalizeComponent("locale=a%zzb"));
        assertEquals("locale=100%", V1HmacAuthenticator.canonicalizeComponent("locale=100%"));
        assertEquals("locale=a%", V1HmacAuthenticator.canonicalizeComponent("locale=a%"));
        assertEquals("locale=a%2", V1HmacAuthenticator.canonicalizeComponent("locale=a%2"));
    }

    /**
     * Goes through the real URI building of the communicator, so the wire form and the signing are tested together.
     * The communicator sends a space as {@code +}, which the platform treats as a literal {@code +} when it
     * calculates the signature.
     */
    @Test
    void shouldSignWhatThePlatformExpectsForARequestBuiltByTheCommunicator() throws GeneralSecurityException {
        UriBuildingCommunicator communicator = new UriBuildingCommunicator(authenticator);
        List<RequestParam> requestParams = Arrays.asList(
                new RequestParam("locale", "en GB é & + / %"),
                new RequestParam("x y", "1"));

        URI uri = communicator.buildUri("/v2/m/products", requestParams);
        String authorization = authenticator.getAuthorization(
                "GET", uri, Collections.singletonList(new RequestHeader("Date", DATE)));

        assertEquals("/v2/m/products?locale=en+GB+%C3%A9+%26+%2B+%2F+%25&x+y=1", uri.getRawPath() + "?" + uri.getRawQuery());
        assertEquals(
                "GCS v1HMAC:apiKeyId:" + sign(DATE, "", "/v2/m/products?locale=en+GB+é+&+++%2F+%&x+y=1"),
                authorization);
    }

    private static String sign(String date, String gcsHeaders, String resource) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec("secretApiKey".getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String dataToSign = "GET\n\n" + date + "\n" + gcsHeaders + resource + "\n";
        return Base64.getEncoder().encodeToString(mac.doFinal(dataToSign.getBytes(StandardCharsets.UTF_8)));
    }

    private static class UriBuildingCommunicator extends DefaultCommunicator {

        UriBuildingCommunicator(Authenticator authenticator) {
            super(URI.create("http://localhost:8080"), mock(Connection.class), authenticator,
                    mock(MetadataProvider.class), mock(Marshaller.class));
        }

        URI buildUri(String relativePath, List<RequestParam> requestParameters) {
            return toAbsoluteURI(relativePath, requestParameters);
        }
    }
}
