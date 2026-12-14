# Upstream changes

Upstream moved from [`949724883989`](https://gitlab.com/openid/Conformance-suite/-/commit/949724883989f9f067ea728c7c13cacc18bbd81f) to [`dd82c6d92fab`](https://gitlab.com/openid/Conformance-suite/-/commit/dd82c6d92fab7251432e03aeb01686e490c3dcf1) (2026-12-09, [compare](https://gitlab.com/openid/Conformance-suite/-/compare/949724883989f9f067ea728c7c13cacc18bbd81f...dd82c6d92fab7251432e03aeb01686e490c3dcf1)). 19 ported symbols have upstream changes.

| Ported in | Upstream file | Change |
|---|---|---|
| `src/op/authorization.ts#checkCallbackContentTypeIsFormUrlEncoded` | [condition/client/CheckCallbackContentTypeIsFormUrlEncoded.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/CheckCallbackContentTypeIsFormUrlEncoded.java) | +3 −1 |
| `src/op/discovery-endpoint.ts#performFapi2EndpointVerification` | [fapi2spfinal/AbstractFAPI2SPFinalDiscoveryEndpointVerification.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalDiscoveryEndpointVerification.java) | +2 −2 |
| `src/op/discovery-endpoint.ts#performFapi2EndpointVerification` | [fapi2spfinal/FAPI2ProfileBehavior.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2ProfileBehavior.java) | +1 −1 |
| `src/op/endpoint.ts#checkContentType` | [condition/client/AbstractCheckEndpointContentTypeReturned.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/AbstractCheckEndpointContentTypeReturned.java) | +2 −1 |
| `src/op/id-token.ts#validateIdTokenACRClaimAgainstRequest` | [condition/client/ValidateIdTokenACRClaimAgainstRequest.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenACRClaimAgainstRequest.java) | +9 −1 |
| `src/op/id-token.ts#validateIdTokenNonce` | [condition/client/ValidateIdTokenNonce.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenNonce.java) | +5 −1 |
| `src/op/refresh-token.ts#refreshTokenRequestExpectingErrorSteps` | [sequence/client/RefreshTokenRequestExpectingErrorSteps.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestExpectingErrorSteps.java) | +4 −9 |
| `src/op/tls.ts#checkInsecureCiphers` | [condition/common/AbstractCheckInsecureCiphers.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/common/AbstractCheckInsecureCiphers.java) | +11 −4 |
| `src/op/token.ts#callTokenEndpointAllowingTLSFailure` | [condition/client/CallTokenEndpointAllowingTLSFailure.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingTLSFailure.java) | +2 −7 |
| `src/rp/fapi2.ts#startEmulatedFapi2As` | [fapi2spfinal/AbstractFAPI2SPFinalClientTest.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalClientTest.java) | +29 −9 |
| `src/rp/jwks.ts#augmentRealJwksWithDecoys` | [condition/client/AugmentRealJwksWithDecoys.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/AugmentRealJwksWithDecoys.java) | +85 −30 |
| `src/rp/jwks.ts#setRsaAltServerJwks` | [condition/as/SetRsaAltServerJwks.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/as/SetRsaAltServerJwks.java) | +12 −7 |
| `src/rp/op.ts#startEmulatedOp` | [openid/client/AbstractOIDCCClientTest.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTest.java) | +2 −2 |
| `tests/fapi2/message-signing.spec.ts#fapi2-security-profile-final-ensure-holder-of-key-required` | [fapi2spfinal/FAPI2SPFinalEnsureHolderOfKeyRequired.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalEnsureHolderOfKeyRequired.java) | +22 −8 |
| `tests/fapi2/message-signing.spec.ts#fapi2-security-profile-final-refresh-token` | [fapi2spfinal/FAPI2SPFinalRefreshToken.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalRefreshToken.java) | +10 −14 |
| `tests/op/basic.spec.ts#oidcc-refresh-token` | [openid/OIDCCRefreshToken.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java) | +1 −1 |
| `tests/rp/3rdparty-init-login.spec.ts#oidcc-client-test-3rd-party-init-login` | [openid/client/OIDCCClient3rdPartyInitiatedLoginTest.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/openid/client/OIDCCClient3rdPartyInitiatedLoginTest.java) | +41 −16 |
| `tests/rp/config.spec.ts#oidcc-client-test-signing-key-rotation` | [openid/client/config/OIDCCClientTestSigningKeyRotation.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestSigningKeyRotation.java) | +1 −2 |
| `tests/rp/fapi2-message-signing.spec.ts#fapi2-security-profile-final-client-test-happy-path-no-mtls-endpoint-aliases` | [fapi2spfinal/FAPI2SPFinalClientTestHappyPathNoMtlsEndpointAliases.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalClientTestHappyPathNoMtlsEndpointAliases.java) | +3 −0 |

### `src/op/authorization.ts#checkCallbackContentTypeIsFormUrlEncoded`

[condition/client/CheckCallbackContentTypeIsFormUrlEncoded.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/CheckCallbackContentTypeIsFormUrlEncoded.java)

```diff
diff --git a/src/main/java/net/openid/conformance/condition/client/CheckCallbackContentTypeIsFormUrlEncoded.java b/src/main/java/net/openid/conformance/condition/client/CheckCallbackContentTypeIsFormUrlEncoded.java
index 69f1030e7..d83f2401f 100644
--- a/src/main/java/net/openid/conformance/condition/client/CheckCallbackContentTypeIsFormUrlEncoded.java
+++ b/src/main/java/net/openid/conformance/condition/client/CheckCallbackContentTypeIsFormUrlEncoded.java
@@ -16,7 +16,9 @@ public class CheckCallbackContentTypeIsFormUrlEncoded extends AbstractCondition
 			throw error("content-type header to redirect_uri is missing", args("expected", expected));
 		}
 
-		if (!contentType.equals(expected)) {
+		// parameters such as charset are not part of the media type, whose name is case-insensitive (RFC 9110 Section 8.3.1)
+		String mimeType = AbstractCheckEndpointContentTypeReturned.getMimeTypeFromContentType(contentType);
+		if (!expected.equalsIgnoreCase(mimeType)) {
 			throw error("content-type header to redirect_uri does not have the expected value", args("content_type", contentType, "expected", expected));
 		}
 

```

### `src/op/discovery-endpoint.ts#performFapi2EndpointVerification`

[fapi2spfinal/AbstractFAPI2SPFinalDiscoveryEndpointVerification.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalDiscoveryEndpointVerification.java)

```diff
diff --git a/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalDiscoveryEndpointVerification.java b/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalDiscoveryEndpointVerification.java
index 58bfac73f..94b328d15 100644
--- a/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalDiscoveryEndpointVerification.java
+++ b/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalDiscoveryEndpointVerification.java
@@ -62,7 +62,7 @@ public abstract class AbstractFAPI2SPFinalDiscoveryEndpointVerification extends
 	{
 		@Override
 		public void evaluate() {
-			callAndContinueOnFailure(EnsureServerConfigurationSupportsMTLS.class, Condition.ConditionResult.FAILURE, "FAPI2-SP-FINAL-5.3.3.1-5");
+			callAndContinueOnFailure(EnsureServerConfigurationSupportsMTLS.class, Condition.ConditionResult.FAILURE, "FAPI2-SP-FINAL-5.3.2.1-6");
 
 		}
 	}
@@ -130,7 +130,7 @@ public abstract class AbstractFAPI2SPFinalDiscoveryEndpointVerification extends
 		if (isDpop) {
 			callAndContinueOnFailure(FAPI2CheckDpopSigningAlgValuesSupported.class, Condition.ConditionResult.FAILURE, "FAPI2-SP-FINAL-5.4-1");
 		} else {
-			callAndContinueOnFailure(CheckTLSClientCertificateBoundAccessTokensTrue.class, Condition.ConditionResult.FAILURE, "FAPI2-SP-FINAL-5.3.3.1-5", "RFC8705-3.3");
+			callAndContinueOnFailure(CheckTLSClientCertificateBoundAccessTokensTrue.class, Condition.ConditionResult.FAILURE, "FAPI2-SP-FINAL-5.3.2.1-5", "RFC8705-3.3");
 		}
 
 		if (! clientCredentialsGrant && isOpenId) {

```

### `src/op/discovery-endpoint.ts#performFapi2EndpointVerification`

[fapi2spfinal/FAPI2ProfileBehavior.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2ProfileBehavior.java)

```diff
diff --git a/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2ProfileBehavior.java b/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2ProfileBehavior.java
index f228ab361..d3d218931 100644
--- a/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2ProfileBehavior.java
+++ b/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2ProfileBehavior.java
@@ -460,7 +460,7 @@ public class FAPI2ProfileBehavior {
 
 	/**
 	 * Configure client attestation keys if needed.
-	 * VCI overrides to generate attestation keys and JWT.
+	 * VCI overrides to call the challenge endpoint and generate the client instance key.
 	 */
 	public ConditionSequence configureClientAttestation() {
 		// plain FAPI: no client attestation

```

### `src/op/endpoint.ts#checkContentType`

[condition/client/AbstractCheckEndpointContentTypeReturned.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/AbstractCheckEndpointContentTypeReturned.java)

```diff
diff --git a/src/main/java/net/openid/conformance/condition/client/AbstractCheckEndpointContentTypeReturned.java b/src/main/java/net/openid/conformance/condition/client/AbstractCheckEndpointContentTypeReturned.java
index 53526e24e..e8473b6bf 100644
--- a/src/main/java/net/openid/conformance/condition/client/AbstractCheckEndpointContentTypeReturned.java
+++ b/src/main/java/net/openid/conformance/condition/client/AbstractCheckEndpointContentTypeReturned.java
@@ -12,7 +12,8 @@ public abstract class AbstractCheckEndpointContentTypeReturned extends AbstractC
 
 		String mimeType = getMimeTypeFromContentType(contentType);
 
-		if (expected.equals(mimeType)) {
+		// Media type names are case-insensitive (RFC 9110 Section 8.3.1).
+		if (expected.equalsIgnoreCase(mimeType)) {
 			logSuccess(headersEnvKey + " Content-Type: header is " + expected);
 			return env;
 		}

```

### `src/op/id-token.ts#validateIdTokenACRClaimAgainstRequest`

[condition/client/ValidateIdTokenACRClaimAgainstRequest.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenACRClaimAgainstRequest.java)

```diff
diff --git a/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenACRClaimAgainstRequest.java b/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenACRClaimAgainstRequest.java
index 8b1468d2c..a524c1f2a 100644
--- a/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenACRClaimAgainstRequest.java
+++ b/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenACRClaimAgainstRequest.java
@@ -24,6 +24,14 @@ public class ValidateIdTokenACRClaimAgainstRequest extends AbstractCondition {
 			}
 		}
 
+		// OIDC Core 5.5.1.1 only requires a match for an essential claim with specific values.
+		JsonElement acr = env.getElementFromObject("authorization_endpoint_request", "claims.id_token.acr");
+		if (acr == null || acr.isJsonNull()
+			|| !Boolean.TRUE.equals(env.getBoolean("authorization_endpoint_request", "claims.id_token.acr.essential"))) {
+			logSuccess("No essential acr value to match in the ID Token");
+			return env;
+		}
+
 		JsonElement requestedAcrValue = env.getElementFromObject("authorization_endpoint_request", "claims.id_token.acr.value");
 		JsonElement requestedAcrValues = env.getElementFromObject("authorization_endpoint_request", "claims.id_token.acr.values");
 		ArrayList<String> requestedValues = new ArrayList<>();
@@ -35,7 +43,7 @@ public class ValidateIdTokenACRClaimAgainstRequest extends AbstractCondition {
 		} else if (requestedAcrValue != null) {
 			requestedValues.add(OIDFJSON.getString(requestedAcrValue));
 		} else {
-			logSuccess("Nothing to check; the conformance suite did not request an acr claim in request object");
+			logSuccess("The essential acr claim did not name a specific value");
 			return env;
 		}
 

```

### `src/op/id-token.ts#validateIdTokenNonce`

[condition/client/ValidateIdTokenNonce.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenNonce.java)

```diff
diff --git a/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenNonce.java b/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenNonce.java
index b1cd18992..eb46c4c53 100644
--- a/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenNonce.java
+++ b/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenNonce.java
@@ -14,7 +14,11 @@ public class ValidateIdTokenNonce extends AbstractCondition {
 
 		String expectedNonce = env.getString("nonce");
 
-		if (incomingNonce == null && expectedNonce == null) {
+		if (expectedNonce == null) {
+			if (incomingNonce != null) {
+				throw error("id_token contains a nonce claim, but no nonce was sent in the authorization request.",
+					args("actual", incomingNonce));
+			}
 			logSuccess("nonce is not in id_token, as expected.");
 			return env;
 		}

```

### `src/op/refresh-token.ts#refreshTokenRequestExpectingErrorSteps`

[sequence/client/RefreshTokenRequestExpectingErrorSteps.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestExpectingErrorSteps.java)

```diff
diff --git a/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestExpectingErrorSteps.java b/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestExpectingErrorSteps.java
index 5e180d52d..3848f2cbb 100644
--- a/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestExpectingErrorSteps.java
+++ b/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestExpectingErrorSteps.java
@@ -2,7 +2,6 @@ package net.openid.conformance.sequence.client;
 
 import net.openid.conformance.condition.Condition;
 import net.openid.conformance.condition.Condition.ConditionResult;
-import net.openid.conformance.condition.client.AddScopeToTokenEndpointRequest;
 import net.openid.conformance.condition.client.CallTokenEndpointAllowingDpopNonceErrorAndReturnFullResponse;
 import net.openid.conformance.condition.client.CallTokenEndpointAndReturnFullResponse;
 import net.openid.conformance.condition.client.CheckErrorFromTokenEndpointResponseErrorInvalidGrant;
@@ -18,26 +17,22 @@ import java.util.stream.Collectors;
 
 public class RefreshTokenRequestExpectingErrorSteps extends AbstractConditionSequence {
 
-	private boolean secondClient;
 	private boolean isDpop;
 	private Class<? extends ConditionSequence> addClientAuthenticationToTokenEndpointRequest;
 
-	public RefreshTokenRequestExpectingErrorSteps(boolean secondClient, Class<? extends ConditionSequence> addClientAuthenticationToTokenEndpointRequest) {
-		this(secondClient, addClientAuthenticationToTokenEndpointRequest, false);
+	public RefreshTokenRequestExpectingErrorSteps(Class<? extends ConditionSequence> addClientAuthenticationToTokenEndpointRequest) {
+		this(addClientAuthenticationToTokenEndpointRequest, false);
 	}
 
-	public RefreshTokenRequestExpectingErrorSteps(boolean secondClient, Class<? extends ConditionSequence> addClientAuthenticationToTokenEndpointRequest, boolean isDpop) {
-		this.secondClient = secondClient;
+	public RefreshTokenRequestExpectingErrorSteps(Class<? extends ConditionSequence> addClientAuthenticationToTokenEndpointRequest, boolean isDpop) {
 		this.isDpop = isDpop;
 		this.addClientAuthenticationToTokenEndpointRequest = addClientAuthenticationToTokenEndpointRequest;
 	}
 
 	@Override
 	public void evaluate() {
+		// Omit scope so the request tests the refresh token without introducing a scope mismatch (RFC6749-6).
 		callAndStopOnFailure(CreateRefreshTokenRequest.class);
-		if (!secondClient) {
-			callAndStopOnFailure(AddScopeToTokenEndpointRequest.class, "RFC6749-6");
-		}
 
 		call(exec().mapKey("request_form_parameters", "token_endpoint_request_form_parameters")
 			.mapKey("request_headers", "token_endpoint_request_headers"));

```

### `src/op/tls.ts#checkInsecureCiphers`

[condition/common/AbstractCheckInsecureCiphers.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/common/AbstractCheckInsecureCiphers.java)

```diff
diff --git a/src/main/java/net/openid/conformance/condition/common/AbstractCheckInsecureCiphers.java b/src/main/java/net/openid/conformance/condition/common/AbstractCheckInsecureCiphers.java
index d0b7adf52..a81b91787 100644
--- a/src/main/java/net/openid/conformance/condition/common/AbstractCheckInsecureCiphers.java
+++ b/src/main/java/net/openid/conformance/condition/common/AbstractCheckInsecureCiphers.java
@@ -6,6 +6,7 @@ import net.openid.conformance.condition.ConditionError;
 import net.openid.conformance.condition.PreEnvironment;
 import net.openid.conformance.condition.util.NoopTlsAuthentication;
 import net.openid.conformance.testmodule.Environment;
+import net.openid.conformance.util.FAPITLSClient.ServerHelloReceived;
 import org.bouncycastle.tls.AlertDescription;
 import org.bouncycastle.tls.DefaultTlsClient;
 import org.bouncycastle.tls.NameType;
@@ -134,10 +135,9 @@ public abstract class AbstractCheckInsecureCiphers extends AbstractCondition {
 
 	/**
 	 * Connect with TLS 1.2 + BC's default cipher list to determine whether the server
-	 * supports TLS 1.2 at all. Returns true on a completed handshake; false when the
-	 * server rejects the handshake at the TLS layer (protocol_version, handshake_failure,
-	 * or TCP reset). Any other IOException is treated as an unexpected probe failure and
-	 * surfaced via {@code throw error(...)} so it remains attributable.
+	 * supports TLS 1.2. Stop at ServerHello so client authentication is not required.
+	 * Returns false when the server rejects the probe before ServerHello with
+	 * protocol_version, handshake_failure, or TCP reset. Other errors fail the probe.
 	 */
 	private boolean probeTls12Supported(String host, int port) {
 		Socket socket = null;
@@ -159,9 +159,16 @@ public abstract class AbstractCheckInsecureCiphers extends AbstractCondition {
 				protected Vector<ServerName> getSNIServerNames() {
 					return new Vector<ServerName>(List.of(new ServerName(NameType.host_name, host.getBytes(StandardCharsets.UTF_8))));
 				}
+
+				@Override
+				public void notifyServerVersion(ProtocolVersion serverVersion) throws IOException {
+					throw new ServerHelloReceived(serverVersion);
+				}
 			};
 			protocol.connect(client);
 			return true;
+		} catch (ServerHelloReceived e) {
+			return ProtocolVersion.TLSv12.equals(e.getServerVersion());
 		} catch (IOException e) {
 			if ((e instanceof TlsFatalAlertReceived received)
 					&& (received.getAlertDescription() == AlertDescription.protocol_version

```

### `src/op/token.ts#callTokenEndpointAllowingTLSFailure`

[condition/client/CallTokenEndpointAllowingTLSFailure.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingTLSFailure.java)

```diff
diff --git a/src/main/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingTLSFailure.java b/src/main/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingTLSFailure.java
index 3e56858ac..837f69ecb 100644
--- a/src/main/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingTLSFailure.java
+++ b/src/main/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingTLSFailure.java
@@ -3,12 +3,8 @@ package net.openid.conformance.condition.client;
 import com.google.gson.JsonParseException;
 import net.openid.conformance.condition.PreEnvironment;
 import net.openid.conformance.testmodule.Environment;
-import org.springframework.web.client.ResourceAccessException;
 import org.springframework.web.client.RestClientException;
 
-import javax.net.ssl.SSLException;
-import java.net.SocketException;
-
 public class CallTokenEndpointAllowingTLSFailure extends CallTokenEndpointAndReturnFullResponse {
 
 	@Override
@@ -22,10 +18,9 @@ public class CallTokenEndpointAllowingTLSFailure extends CallTokenEndpointAndRet
 
 	@Override
 	protected Environment handleClientException(Environment env, RestClientException e) {
-		if (e instanceof ResourceAccessException &&
-			(e.getCause() instanceof SSLException || e.getCause() instanceof SocketException)) {
+		if (TlsConnectionFailure.isTlsConnectionFailure(e)) {
 			env.putBoolean("token_endpoint_response_ssl_error", true);
-			logSuccess("Call to token_endpoint failed due to a TLS issue", ex(e));
+			logSuccess("Call to token_endpoint was rejected at the TLS or connection level", ex(e));
 			return env;
 		}
 		return super.handleClientException(env, e);

```

### `src/rp/fapi2.ts#startEmulatedFapi2As`

[fapi2spfinal/AbstractFAPI2SPFinalClientTest.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalClientTest.java)

```diff
diff --git a/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalClientTest.java b/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalClientTest.java
index aa3013d71..23e4e8539 100644
--- a/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalClientTest.java
+++ b/src/main/java/net/openid/conformance/fapi2spfinal/AbstractFAPI2SPFinalClientTest.java
@@ -32,6 +32,8 @@ import net.openid.conformance.condition.as.CheckClientIdMatchesOnTokenRequestIfP
 import net.openid.conformance.condition.as.CheckForClientCertificate;
 import net.openid.conformance.condition.as.CheckForUnexpectedClaimsInRequestObject;
 import net.openid.conformance.condition.as.CheckForUnexpectedOpenIdClaims;
+import net.openid.conformance.condition.as.CheckForUnexpectedParametersInSignedPAREndpointRequest;
+import net.openid.conformance.condition.as.CheckForUnexpectedParametersInSignedPAREndpointRequestWithClientAssertion;
 import net.openid.conformance.condition.as.CheckPkceCodeVerifier;
 import net.openid.conformance.condition.as.CheckRequestClaimsParameterMemberValues;
 import net.openid.conformance.condition.as.CheckRequestClaimsParameterValues;
@@ -52,6 +54,7 @@ import net.openid.conformance.condition.as.EnsureAuthorizationRequestContainsPkc
 import net.openid.conformance.condition.as.EnsureAuthorizationRequestContainsStateParameter;
 import net.openid.conformance.condition.as.EnsureClaimsParameterNotPresentInPlainOAuthRequest;
 import net.openid.conformance.condition.as.EnsureClientCertificateMatches;
+import net.openid.conformance.condition.as.EnsureClientIdIsNotEmptyOnTokenRequestIfPresent;
 import net.openid.conformance.condition.as.EnsureClientIdInAuthorizationRequestParametersMatchRequestObject;
 import net.openid.conformance.condition.as.EnsureMatchingClientId;
 import net.openid.conformance.condition.as.EnsureMatchingRedirectUriInRequestObject;
@@ -61,6 +64,8 @@ import net.openid.conformance.condition.as.EnsurePAREndpointRequestDoesNotContai
 import net.openid.conformance.condition.as.EnsureRequestObjectDoesNotContainRequestOrRequestUri;
 import net.openid.conformance.condition.as.EnsureRequestObjectDoesNotContainSubWithClientId;
 import net.openid.conformance.condition.as.EnsureResponseTypeIsCode;
+import net.openid.conformance.condition.as.EnsureSignedPAREndpointRequestContainsRequestParameter;
+import net.openid.conformance.condition.as.EnsureUnsignedPAREndpointRequestDoesNotContainRequestParameter;
 import net.openid.conformance.condition.as.ExtractClientCertificateFromRequestHeaders;
 import net.openid.conformance.condition.as.ExtractNonceFromAuthorizationRequest;
 import net.openid.conformance.condition.as.ExtractParAuthorizationCodeDpopBindingKey;
@@ -725,8 +730,7 @@ public abstract class AbstractFAPI2SPFinalClientTest extends AbstractTestModule
 		}
 		callAndContinueOnFailure(AugmentRealJwksWithDecoys.class, ConditionResult.WARNING, "FAPI2-SP-FINAL-5.4.3-3");
 		callAndStopOnFailure(SetRsaAltServerJwks.class);
-		// published in all RP tests so the check does not depend on when the client last fetched/cached
-		// the JWKS; must stay after SetRsaAltServerJwks, which rebuilds server_public_jwks
+		// published in all RP tests so the check does not depend on when the client last fetched/cached the JWKS
 		callAndStopOnFailure(AddUnusableKeysToServerPublicJwks.class, "RFC7517-5");
 	}
 
@@ -794,8 +798,8 @@ public abstract class AbstractFAPI2SPFinalClientTest extends AbstractTestModule
 		} else if (path.equals("token")) {
 			refuseIfStartingShutdown(path);
 			if (tokenEndpointRequiresMtls()) {
-				throw new TestFailureException(getId(), "The token endpoint must be called over an mTLS secured connection " +
-					"using the token_endpoint found in mtls_endpoint_aliases.");
+				throw new TestFailureException(getId(), "invalid_client",
+					"The token endpoint must be called over an mTLS secured connection using the token_endpoint found in mtls_endpoint_aliases.");
 			}
 			if (clientMustUseMtlsAlias("token_endpoint")) {
 				throw new TestFailureException(getId(), "invalid_client",
@@ -845,7 +849,7 @@ public abstract class AbstractFAPI2SPFinalClientTest extends AbstractTestModule
 				setStatus(Status.WAITING);
 			}
 		}
-		throw new TestFailureException(getId(), "Got unexpected HTTP call to " + path);
+		return unexpectedHttpRequest(path, env.getObject(requestId));
 	}
 
 	/**
@@ -930,7 +934,7 @@ public abstract class AbstractFAPI2SPFinalClientTest extends AbstractTestModule
 		if (profileBehavior.claimsHttpMtlsPath(path)) {
 			return profileBehavior.handleProfileSpecificMtlsPath(requestId, path);
 		}
-		throw new TestFailureException(getId(), "Got unexpected HTTP (using mtls) call to " + path);
+		return unexpectedHttpRequest(path, env.getObject(requestId));
 	}
 
 	protected void validateResourceEndpointHeaders() {
@@ -1179,6 +1183,11 @@ public abstract class AbstractFAPI2SPFinalClientTest extends AbstractTestModule
 	protected void authenticateParEndpointRequest(String requestId) {
 		call(exec().mapKey("token_endpoint_request", requestId));
 
+		// later client_id checks see the request object's value, not the PAR form's
+		callAndStopOnFailure(CheckClientIdMatchesOnTokenRequestIfPresent.class, ConditionResult.FAILURE,
+			profileBehavior.getParClientIdRequirements());
+		callAndContinueOnFailure(EnsureClientIdIsNotEmptyOnTokenRequestIfPresent.class, ConditionResult.WARNING, "RFC6749-3.1");
+
 		if(clientAuthType == ClientAuthType.MTLS || profileRequiresMtlsEverywhere) {
 			// there is generally no requirement to present an MTLS certificate at the PAR endpoint when using private_key_jwt.
 			// (This differs to the token endpoint, where an MTLS certificate must always be presented, as one is
@@ -1199,9 +1208,18 @@ public abstract class AbstractFAPI2SPFinalClientTest extends AbstractTestModule
 	}
 
 	protected void extractParEndpointRequest() {
-		skipIfElementMissing("par_endpoint_http_request", "body_form_params.request", ConditionResult.INFO, ExtractRequestObjectFromPAREndpointRequest.class, ConditionResult.FAILURE, "PAR-3");
+		if (fapi2AuthRequestMethod == FAPI2AuthRequestMethod.SIGNED_NON_REPUDIATION) {
+			callAndStopOnFailure(EnsureSignedPAREndpointRequestContainsRequestParameter.class, "FAPI2-MS-ID1-5.3.2-1");
+			callAndStopOnFailure(ExtractRequestObjectFromPAREndpointRequest.class, "PAR-3");
+			if (clientAuthType == ClientAuthType.PRIVATE_KEY_JWT) {
+				callAndContinueOnFailure(CheckForUnexpectedParametersInSignedPAREndpointRequestWithClientAssertion.class, ConditionResult.FAILURE, "PAR-3");
+			} else {
+				callAndContinueOnFailure(CheckForUnexpectedParametersInSignedPAREndpointRequest.class, ConditionResult.FAILURE, "PAR-3");
+			}
+		} else {
+			callAndStopOnFailure(EnsureUnsignedPAREndpointRequestDoesNotContainRequestParameter.class);
+		}
 		callAndStopOnFailure(EnsurePAREndpointRequestDoesNotContainRequestUriParameter.class, "PAR-2.1");
-		call(profileBehavior.additionalParRequestChecks());
 		skipIfElementMissing("authorization_request_object", "jwe_header", ConditionResult.INFO, ValidateEncryptedRequestObjectHasKid.class, ConditionResult.FAILURE, "OIDCC-10.2", "OIDCC-10.2.1");
 	}
 
@@ -1349,7 +1367,9 @@ public abstract class AbstractFAPI2SPFinalClientTest extends AbstractTestModule
 			call(exec().mapKey("incoming_request", requestId));
 		}
 
-		callAndStopOnFailure(CheckClientIdMatchesOnTokenRequestIfPresent.class, ConditionResult.FAILURE, "RFC6749-3.2.1");
+		callAndStopOnFailure(CheckClientIdMatchesOnTokenRequestIfPresent.class, ConditionResult.FAILURE,
+			profileBehavior.getTokenEndpointClientIdRequirements());
+		callAndContinueOnFailure(EnsureClientIdIsNotEmptyOnTokenRequestIfPresent.class, ConditionResult.WARNING, "RFC6749-3.2");
 
 		if (clientAuthType == ClientAuthType.MTLS || isMTLSConstrain()  || profileRequiresMtlsEverywhere) {
 			checkMtlsCertificate();

```

### `src/rp/jwks.ts#augmentRealJwksWithDecoys`

[condition/client/AugmentRealJwksWithDecoys.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/client/AugmentRealJwksWithDecoys.java)

```diff
diff --git a/src/main/java/net/openid/conformance/condition/client/AugmentRealJwksWithDecoys.java b/src/main/java/net/openid/conformance/condition/client/AugmentRealJwksWithDecoys.java
index 04bb5b03c..2e5fbb06e 100644
--- a/src/main/java/net/openid/conformance/condition/client/AugmentRealJwksWithDecoys.java
+++ b/src/main/java/net/openid/conformance/condition/client/AugmentRealJwksWithDecoys.java
@@ -1,6 +1,9 @@
 package net.openid.conformance.condition.client;
 
+import com.google.gson.JsonArray;
+import com.google.gson.JsonElement;
 import com.google.gson.JsonObject;
+import com.google.gson.JsonParser;
 import com.nimbusds.jose.Algorithm;
 import com.nimbusds.jose.JOSEException;
 import com.nimbusds.jose.jwk.ECKey;
@@ -12,6 +15,7 @@ import com.nimbusds.jose.jwk.RSAKey;
 import net.openid.conformance.condition.AbstractCondition;
 import net.openid.conformance.condition.PreEnvironment;
 import net.openid.conformance.testmodule.Environment;
+import net.openid.conformance.testmodule.OIDFJSON;
 import net.openid.conformance.util.JWKUtil;
 
 import java.util.ArrayList;
@@ -25,6 +29,9 @@ import java.util.Set;
 /**
  * Adds additional "decoy" JWKs with the same kid but different algorithms to the {@code server_public_jwks} JWKSet to ensure that
  * clients perform proper JWK lookups by {@code kid} including {@code alg} and {@code kty}.
+ *
+ * <p>The signing key is selected from {@code server_jwks}. One decoy is inserted immediately before and one immediately after that
+ * key in {@code server_public_jwks} (derived from {@code server_jwks} if not yet present); all other published keys are kept.
  */
 public class AugmentRealJwksWithDecoys extends AbstractCondition {
 
@@ -81,17 +88,78 @@ public class AugmentRealJwksWithDecoys extends AbstractCondition {
 			return env;
 		}
 
-		JsonObject publicJwksWithDecoys = generateDecoyPublicKeysAroundGivenPublicKey(env, publicKey);
+		// decoys exercise selection among keys sharing a kid; without a kid there is nothing to share
+		if (publicKey.getKeyID() == null) {
+			logSuccess("Skipping JWKS decoy generation for server_jwks signing key without a kid.");
+			return env;
+		}
+
+		// edited as JSON rather than via JWKSet so already-published keys Nimbus cannot parse are kept
+		JsonObject existingPublicJwks = env.getObject("server_public_jwks");
+		if (existingPublicJwks == null) {
+			existingPublicJwks = JWKUtil.getPublicJwksAsJsonObject(publicJWKSet);
+		}
+		if (!JWKUtil.hasKeysArray(existingPublicJwks)) {
+			throw error("server_public_jwks does not contain a 'keys' array", args("server_public_jwks", existingPublicJwks));
+		}
+		JsonArray existingKeys = existingPublicJwks.getAsJsonArray("keys");
+
+		int realKeyIndex = indexOfKey(existingKeys, publicKey);
+		if (realKeyIndex < 0) {
+			throw error("server_public_jwks does not contain the server signing key from server_jwks",
+				args("server_public_jwks", existingPublicJwks, "kid", publicKey.getKeyID(), "alg", publicKey.getAlgorithm().getName()));
+		}
+
+		List<JWK> decoys = generateDecoyPublicKeys(env, publicKey);
+		JsonArray keysWithDecoys = new JsonArray();
+		for (int i = 0; i < existingKeys.size(); i++) {
+			if (i == realKeyIndex) {
+				keysWithDecoys.add(toJsonObject(decoys.get(0)));
+			}
+			keysWithDecoys.add(existingKeys.get(i).deepCopy());
+			if (i == realKeyIndex) {
+				keysWithDecoys.add(toJsonObject(decoys.get(1)));
+			}
+		}
+		JsonObject publicJwksWithDecoys = existingPublicJwks.deepCopy();
+		publicJwksWithDecoys.add("keys", keysWithDecoys);
 
-		// augment the current server_public_jwks with additional decoy keys
 		env.putObject("server_public_jwks", publicJwksWithDecoys);
 
-		logSuccess("Augmented JWKS with decoy keys.", Map.of("existingJwks", publicJWKSet, "jwksWithDecoys", publicJwksWithDecoys));
+		logSuccess("Augmented JWKS with decoy keys.", Map.of("existingJwks", existingPublicJwks, "jwksWithDecoys", publicJwksWithDecoys));
 
 		return env;
 	}
 
-	JsonObject generateDecoyPublicKeysAroundGivenPublicKey(Environment env, JWK publicKey) {
+	private static int indexOfKey(JsonArray keys, JWK key) {
+		String kid = key.getKeyID();
+		String alg = key.getAlgorithm().getName();
+		for (int i = 0; i < keys.size(); i++) {
+			if (!keys.get(i).isJsonObject()) {
+				continue;
+			}
+			JsonObject candidate = keys.get(i).getAsJsonObject();
+			if (isStringEqual(candidate.get("kid"), kid) && isStringEqual(candidate.get("alg"), alg)) {
+				return i;
+			}
+		}
+		return -1;
+	}
+
+	private static boolean isStringEqual(JsonElement element, String value) {
+		return element != null && element.isJsonPrimitive() && element.getAsJsonPrimitive().isString()
+			&& OIDFJSON.getString(element).equals(value);
+	}
+
+	private static JsonObject toJsonObject(JWK jwk) {
+		return JsonParser.parseString(jwk.toJSONString()).getAsJsonObject();
+	}
+
+	/**
+	 * Generates two decoy public keys with the same kid as the given key but different algorithms. The first decoy is published
+	 * before the real key and the second after it.
+	 */
+	List<JWK> generateDecoyPublicKeys(Environment env, JWK publicKey) {
 
 		String keyID = publicKey.getKeyID();
 		Algorithm alg = publicKey.getAlgorithm();
@@ -120,33 +188,20 @@ public class AugmentRealJwksWithDecoys extends AbstractCondition {
 			}
 		};
 
-		List<JWK> keysWithDecoys = new ArrayList<>();
-		// generate decoy keys
-		switch (alg.getName()) {
-			case "ES256":
-				// generate decoys with same kid for the "other" algorithms
-				keysWithDecoys.add(keyGenerator.createJwkForAlg(env, "EdDSA")); // decoy jwk
-				keysWithDecoys.add(publicKey); // real jwk
-				keysWithDecoys.add(keyGenerator.createJwkForAlg(env, "PS256")); // decoy jwk
-				break;
-			case "EdDSA":
-			case "Ed25519":
-				// EdDSA and Ed25519 are the same curve/kty, so they're treated as the same "family" here
-				keysWithDecoys.add(keyGenerator.createJwkForAlg(env, "ES256"));
-				keysWithDecoys.add(publicKey); // real jwk
-				keysWithDecoys.add(keyGenerator.createJwkForAlg(env, "PS256"));
-				break;
-			case "PS256":
-				keysWithDecoys.add(keyGenerator.createJwkForAlg(env, "EdDSA"));
-				keysWithDecoys.add(publicKey); // real jwk
-				keysWithDecoys.add(keyGenerator.createJwkForAlg(env, "ES256"));
-				break;
-			default:
-				throw error("Invalid FAPI alg detected in JWK", Map.of("alg", alg.getName()));
-		}
+		// generate decoys with same kid for the "other" algorithms
+		List<String> decoyAlgs = switch (alg.getName()) {
+			case "ES256" -> List.of("EdDSA", "PS256");
+			// EdDSA and Ed25519 are the same curve/kty, so they're treated as the same "family" here
+			case "EdDSA", "Ed25519" -> List.of("ES256", "PS256");
+			case "PS256" -> List.of("EdDSA", "ES256");
+			default -> throw error("Invalid FAPI alg detected in JWK", Map.of("alg", alg.getName()));
+		};
 
-		// generate a new JWKS with the real key and the decoys
-		return JWKUtil.getPublicJwksAsJsonObject(new JWKSet(keysWithDecoys));
+		List<JWK> decoys = new ArrayList<>();
+		for (String decoyAlg : decoyAlgs) {
+			decoys.add(keyGenerator.createJwkForAlg(env, decoyAlg).toPublicJWK());
+		}
+		return decoys;
 	}
 
 	/**

```

### `src/rp/jwks.ts#setRsaAltServerJwks`

[condition/as/SetRsaAltServerJwks.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/condition/as/SetRsaAltServerJwks.java)

```diff
diff --git a/src/main/java/net/openid/conformance/condition/as/SetRsaAltServerJwks.java b/src/main/java/net/openid/conformance/condition/as/SetRsaAltServerJwks.java
index d45fb7a72..ec443c5d4 100644
--- a/src/main/java/net/openid/conformance/condition/as/SetRsaAltServerJwks.java
+++ b/src/main/java/net/openid/conformance/condition/as/SetRsaAltServerJwks.java
@@ -1,6 +1,7 @@
 package net.openid.conformance.condition.as;
 
 import com.google.gson.JsonObject;
+import com.google.gson.JsonParser;
 import com.nimbusds.jose.jwk.JWK;
 import com.nimbusds.jose.jwk.JWKSet;
 import net.openid.conformance.condition.AbstractCondition;
@@ -10,12 +11,11 @@ import net.openid.conformance.testmodule.Environment;
 import net.openid.conformance.util.JWKUtil;
 
 import java.text.ParseException;
-import java.util.ArrayList;
-import java.util.List;
 
 /**
  * Set an RSA key with no specified alg as the alt signing JWK.
- * The new public key is also added to the server's list of public keys in the jwks_uri
+ * The new public key is also appended to the server's list of public keys in the jwks_uri ({@code server_public_jwks},
+ * derived from {@code server_jwks} if not yet present); keys already published there are kept.
  */
 public class SetRsaAltServerJwks extends AbstractCondition {
 
@@ -52,10 +52,15 @@ public class SetRsaAltServerJwks extends AbstractCondition {
 			// Alt RSA signing key with alg NONE.
 			JWK altPrivateKey = JWK.parse(altRsaKey);
 
-			List<JWK> newJwksList = new ArrayList<>(jwks.getKeys());
-			newJwksList.add(altPrivateKey);
-			JWKSet newJwkSet = new JWKSet(newJwksList);
-			JsonObject publicJwks = JWKUtil.getPublicJwksAsJsonObject(newJwkSet);
+			// edited as JSON rather than via JWKSet so already-published keys Nimbus cannot parse are kept
+			JsonObject existingPublicJwks = env.getObject("server_public_jwks");
+			JsonObject publicJwks = existingPublicJwks != null
+				? existingPublicJwks.deepCopy()
+				: JWKUtil.getPublicJwksAsJsonObject(jwks);
+			if (!JWKUtil.hasKeysArray(publicJwks)) {
+				throw error("server_public_jwks does not contain a 'keys' array", args("server_public_jwks", publicJwks));
+			}
+			publicJwks.getAsJsonArray("keys").add(JsonParser.parseString(altPrivateKey.toPublicJWK().toJSONString()));
 
 			env.putObject("server_public_jwks", publicJwks);
 			log("generated new alt RSA key configuration");

```

### `src/rp/op.ts#startEmulatedOp`

[openid/client/AbstractOIDCCClientTest.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTest.java)

```diff
diff --git a/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTest.java b/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTest.java
index 416e9aaf9..d4141b779 100644
--- a/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTest.java
+++ b/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTest.java
@@ -488,7 +488,7 @@ public abstract class AbstractOIDCCClientTest extends AbstractTestModule {
 		if (path.equals("token")) {
 			responseObject = handleTokenEndpointRequest(requestId);
 		} else {
-			throw new TestFailureException(getId(), "Got unexpected MTLS HTTP call to " + path);
+			responseObject = reportUnexpectedHttpRequest(path, env.getObject(requestId));
 		}
 		if (!finishTestIfAllRequestsAreReceived()) {
 			setStatus(Status.WAITING);
@@ -578,7 +578,7 @@ public abstract class AbstractOIDCCClientTest extends AbstractTestModule {
 
 		} else {
 
-			throw new TestFailureException(getId(), "Got unexpected HTTP call to " + path);
+			return reportUnexpectedHttpRequest(path, env.getObject(requestId));
 
 		}
 	}

```

### `tests/fapi2/message-signing.spec.ts#fapi2-security-profile-final-ensure-holder-of-key-required`

[fapi2spfinal/FAPI2SPFinalEnsureHolderOfKeyRequired.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalEnsureHolderOfKeyRequired.java)

```diff
diff --git a/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalEnsureHolderOfKeyRequired.java b/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalEnsureHolderOfKeyRequired.java
index 402c7e071..d35d4c071 100644
--- a/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalEnsureHolderOfKeyRequired.java
+++ b/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalEnsureHolderOfKeyRequired.java
@@ -153,14 +153,8 @@ public class FAPI2SPFinalEnsureHolderOfKeyRequired extends AbstractFAPI2SPFinalS
 		// returns invalid_client (it cannot identify the client) rather than the holder-of-key error we expect.
 		addClientAuthenticationToTokenEndpointRequest();
 
-		if (isDpop()) {
-			// nothing to do; creating the new request above cleared out any previous DPoP header, so the request
-			// carries no DPoP proof. That missing holder-of-key mechanism is what this test checks the server rejects.
-		} else {
-			callAndStopOnFailure(RemoveMTLSCertificates.class);
-		}
+		callTokenEndpointWithoutHolderOfKey();
 
-		callAndStopOnFailure(CallTokenEndpointAllowingTLSFailure.class, Condition.ConditionResult.FAILURE,  "FAPI2-SP-FINAL-5.3.2.1-6");
 		boolean sslError = env.getBoolean("token_endpoint_response_ssl_error");
 		if (sslError) {
 			// the ssl connection was dropped; that's an acceptable way for a server to indicate that a TLS client cert
@@ -173,7 +167,7 @@ public class FAPI2SPFinalEnsureHolderOfKeyRequired extends AbstractFAPI2SPFinalS
 			callAndContinueOnFailure(CheckTokenEndpointReturnedJsonContentType.class, Condition.ConditionResult.WARNING, "OIDCC-3.1.3.4");
 
 			if (env.getBoolean(CheckTokenEndpointReturnedJsonContentType.tokenEndpointResponseWasJsonKey)) {
-				call(sequence(validateTokenEndpointResponseSteps));
+				call(sequence(getValidateTokenEndpointResponseSteps()));
 				callAndContinueOnFailure(ValidateErrorFromTokenEndpointResponseError.class, Condition.ConditionResult.FAILURE, "RFC6749-5.2");
 				callAndContinueOnFailure(CheckErrorDescriptionFromTokenEndpointResponseErrorContainsCRLFTAB.class, Condition.ConditionResult.WARNING, "RFC6749-5.2");
 				callAndContinueOnFailure(ValidateErrorDescriptionFromTokenEndpointResponseError.class, Condition.ConditionResult.FAILURE, "RFC6749-5.2");
@@ -184,6 +178,26 @@ public class FAPI2SPFinalEnsureHolderOfKeyRequired extends AbstractFAPI2SPFinalS
 		fireTestFinished();
 	}
 
+	/**
+	 * Calls the token endpoint with the request built by performPostAuthorizationFlow, leaving out the
+	 * holder-of-key mechanism. Must set token_endpoint_response_ssl_error, and token_endpoint_response_full
+	 * unless the TLS connection was dropped.
+	 */
+	protected void callTokenEndpointWithoutHolderOfKey() {
+		if (isDpop()) {
+			// nothing to do; creating the new request above cleared out any previous DPoP header, so the request
+			// carries no DPoP proof. That missing holder-of-key mechanism is what this test checks the server rejects.
+		} else {
+			callAndStopOnFailure(RemoveMTLSCertificates.class);
+		}
+
+		callAndStopOnFailure(CallTokenEndpointAllowingTLSFailure.class, Condition.ConditionResult.FAILURE,  "FAPI2-SP-FINAL-5.3.2.1-6");
+	}
+
+	protected Class<? extends ConditionSequence> getValidateTokenEndpointResponseSteps() {
+		return validateTokenEndpointResponseSteps;
+	}
+
 	public static class ValidateTokenEndpointResponseWithMTLS extends AbstractConditionSequence {
 		@Override
 		public void evaluate() {

```

### `tests/fapi2/message-signing.spec.ts#fapi2-security-profile-final-refresh-token`

[fapi2spfinal/FAPI2SPFinalRefreshToken.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalRefreshToken.java)

```diff
diff --git a/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalRefreshToken.java b/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalRefreshToken.java
index 819ef5ef3..5dadc3c6b 100644
--- a/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalRefreshToken.java
+++ b/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalRefreshToken.java
@@ -41,7 +41,6 @@ import net.openid.conformance.variant.ClientAuthType;
 import net.openid.conformance.variant.FAPI2FinalOPProfile;
 import net.openid.conformance.variant.VariantNotApplicable;
 import net.openid.conformance.variant.VariantSetup;
-import net.openid.conformance.vci10issuer.condition.clientattestation.CreateClientAttestationJwt;
 import net.openid.conformance.vci10issuer.condition.clientattestation.GenerateClientAttestationClientInstanceKey;
 
 @PublishTestModule(
@@ -149,21 +148,19 @@ public class FAPI2SPFinalRefreshToken extends AbstractFAPI2SPFinalMultipleClient
 				// that was present in the "cnf" claim of the client attestation when the
 				// refresh_token was issued.
 
-				// Snapshot the original instance key + attestation so the test can be restored
-				// to a working state for any subsequent flow (e.g. second-client phase).
+				// Snapshot the original instance key so the test can be restored to a working
+				// state for any subsequent flow (e.g. second-client phase).
 				String origInstanceKey = env.getString("client", "client_instance_key");
 				String origInstanceKeyPublic = env.getString("client", "client_instance_key_public");
-				String origAttestation = env.getString("client", "client_attestation");
 
 				eventLog.startBlock("Attempting to use the refresh_token with a different client instance key");
 
-				// Generate a fresh instance key and re-mint the client attestation JWT with the
-				// new public key in cnf. The resulting refresh request is internally consistent
-				// (PoP signed with K2, attestation cnf=K2) but uses K2 ≠ K1, so the AS must
-				// reject it. The sender-constraint proof is kept in place so a rejection isolates
-				// the §10.3 binding failure mode rather than mixing in missing-PoP.
+				// Generate a fresh instance key; the client authentication sequence mints the
+				// attestation JWT with the new public key in cnf. The resulting refresh request is
+				// internally consistent (PoP signed with K2, attestation cnf=K2) but uses K2 ≠ K1,
+				// so the AS must reject it. The sender-constraint proof is kept in place so a
+				// rejection isolates the §10.3 binding failure mode rather than mixing in missing-PoP.
 				callAndStopOnFailure(GenerateClientAttestationClientInstanceKey.class, "OAuth2-ATCA07-10.3");
-				callAndStopOnFailure(CreateClientAttestationJwt.class, "OAuth2-ATCA07-10.3");
 
 				callAndStopOnFailure(CreateRefreshTokenRequest.class);
 				callAndStopOnFailure(AddScopeToTokenEndpointRequest.class, "RFC6749-6");
@@ -176,7 +173,6 @@ public class FAPI2SPFinalRefreshToken extends AbstractFAPI2SPFinalMultipleClient
 
 				env.putString("client", "client_instance_key", origInstanceKey);
 				env.putString("client", "client_instance_key_public", origInstanceKeyPublic);
-				env.putString("client", "client_attestation", origAttestation);
 
 				eventLog.endBlock();
 			}
@@ -247,8 +243,8 @@ public class FAPI2SPFinalRefreshToken extends AbstractFAPI2SPFinalMultipleClient
 					callAndContinueOnFailure(CheckTokenEndpointHttpStatus400or401.class, ConditionResult.FAILURE, "RFC6749-6");
 					callAndContinueOnFailure(CheckTokenEndpointReturnedJsonContentType.class, ConditionResult.FAILURE, "OIDCC-3.1.3.4");
 					if (getVariant(ClientAuthType.class) == ClientAuthType.CLIENT_ATTESTATION) {
-						// OAuth2-ATCA §6.2 lets the AS use `invalid_client_attestation` /
-						// `use_fresh_attestation` for an attestation-validation failure.
+						// OAuth2-ATCA §6.2 lets the AS use `invalid_client_attestation` for an
+						// attestation-validation failure.
 						callAndContinueOnFailure(CheckTokenEndpointReturnedInvalidClientGrantRequestOrAttestationError.class, ConditionResult.FAILURE, "RFC6749-6", "OAuth2-ATCA07-6.2");
 					} else {
 						callAndContinueOnFailure(CheckTokenEndpointReturnedInvalidClientGrantOrRequestError.class, ConditionResult.FAILURE, "RFC6749-6");
@@ -343,7 +339,7 @@ public class FAPI2SPFinalRefreshToken extends AbstractFAPI2SPFinalMultipleClient
 
 			// try client 2's refresh_token with client 1
 			eventLog.startBlock("Attempting to use refresh_token issued to client 2 with client 1");
-			call(new RefreshTokenRequestExpectingErrorSteps(isSecondClient(), addClientAuthentication, isDpop()));
+			call(new RefreshTokenRequestExpectingErrorSteps(addClientAuthentication, isDpop()));
 			eventLog.endBlock();
 			fireTestFinished();
 		}

```

### `tests/op/basic.spec.ts#oidcc-refresh-token`

[openid/OIDCCRefreshToken.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java)

```diff
diff --git a/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java b/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java
index 6a93931be..1373d15be 100644
--- a/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java
+++ b/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java
@@ -124,7 +124,7 @@ public class OIDCCRefreshToken extends AbstractOIDCCMultipleClient {
 		// try client 2's refresh_token with client 1
 		unmapClient();
 		eventLog.startBlock("Attempting to use refresh_token issued to client 2 with client 1");
-		call(new RefreshTokenRequestExpectingErrorSteps(isSecondClient(), addTokenEndpointClientAuthentication));
+		call(new RefreshTokenRequestExpectingErrorSteps(addTokenEndpointClientAuthentication));
 		eventLog.endBlock();
 	}
 }

```

### `tests/rp/3rdparty-init-login.spec.ts#oidcc-client-test-3rd-party-init-login`

[openid/client/OIDCCClient3rdPartyInitiatedLoginTest.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/openid/client/OIDCCClient3rdPartyInitiatedLoginTest.java)

```diff
diff --git a/src/main/java/net/openid/conformance/openid/client/OIDCCClient3rdPartyInitiatedLoginTest.java b/src/main/java/net/openid/conformance/openid/client/OIDCCClient3rdPartyInitiatedLoginTest.java
index 26c8fc141..5a9b66a7c 100644
--- a/src/main/java/net/openid/conformance/openid/client/OIDCCClient3rdPartyInitiatedLoginTest.java
+++ b/src/main/java/net/openid/conformance/openid/client/OIDCCClient3rdPartyInitiatedLoginTest.java
@@ -3,6 +3,8 @@ package net.openid.conformance.openid.client;
 import net.openid.conformance.condition.as.dynregistration.ValidateClientInitiateLoginUri;
 import net.openid.conformance.testmodule.PublishTestModule;
 import net.openid.conformance.testmodule.TestFailureException;
+import net.openid.conformance.variant.ClientRegistration;
+import net.openid.conformance.variant.VariantConfigurationFields;
 import org.springframework.web.util.UriComponentsBuilder;
 
 @PublishTestModule(
@@ -13,34 +15,57 @@ import org.springframework.web.util.UriComponentsBuilder;
 	configurationFields = {
 	}
 )
+@VariantConfigurationFields(parameter = ClientRegistration.class, value = "static_client", configurationFields = {
+	"client.initiate_login_uri"
+})
 public class OIDCCClient3rdPartyInitiatedLoginTest extends AbstractOIDCCClientTest {
 
 	@Override
 	protected void validateClientMetadata() {
-		callAndStopOnFailure(ValidateClientInitiateLoginUri.class,"OIDCR-2");
+		callAndStopOnFailure(ValidateClientInitiateLoginUri.class, "OIDCR-2");
 
-		// run in background so it gets recorded in the log after the response is sent to the client
-		getTestExecutionManager().runInBackground(() -> {
-			setStatus(Status.RUNNING);
-			String initiateLoginUri = env.getString("client", "initiate_login_uri");
-			String issuer = env.getString("issuer");
+		if (clientRegistrationType == ClientRegistration.DYNAMIC_CLIENT) {
+			// run in background so it gets recorded in the log after the response is sent to the client
+			getTestExecutionManager().runInBackground(() -> {
+				setStatus(Status.RUNNING);
+				redirectToInitiateLoginUri();
+				return "done";
+			});
+		}
+	}
+
+	@Override
+	public void start() {
+		setStatus(Status.RUNNING);
+		if (clientRegistrationType == ClientRegistration.STATIC_CLIENT) {
+			// for a static client the metadata is validated during configure(), before the test can
+			// change status, so the redirect happens here instead
+			redirectToInitiateLoginUri();
+		} else {
+			setStatus(Status.WAITING);
+		}
+	}
 
-			UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(initiateLoginUri);
+	/**
+	 * Sends the user to the client's initiate_login_uri; must be called with status RUNNING, leaves it WAITING.
+	 */
+	private void redirectToInitiateLoginUri() {
+		String initiateLoginUri = env.getString("client", "initiate_login_uri");
+		String issuer = env.getString("issuer");
 
-			builder.queryParam("iss", issuer);
+		UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(initiateLoginUri);
 
-			String redirectTo = builder.toUriString();
+		builder.queryParam("iss", issuer);
 
-			eventLog.log(getName(), args("msg", "Redirecting user to initiate_login_uri - press 'Proceed with test' to continue",
-				"redirect_to", redirectTo,
-				"http", "redirect"));
+		String redirectTo = builder.toUriString();
 
-			setStatus(Status.WAITING);
+		eventLog.log(getName(), args("msg", "Redirecting user to initiate_login_uri - press 'Proceed with test' to continue",
+			"redirect_to", redirectTo,
+			"http", "redirect"));
 
-			browser.goToUrl(redirectTo);
+		setStatus(Status.WAITING);
 
-			return "done";
-		});
+		browser.goToUrl(redirectTo);
 	}
 
 	@Override

```

### `tests/rp/config.spec.ts#oidcc-client-test-signing-key-rotation`

[openid/client/config/OIDCCClientTestSigningKeyRotation.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestSigningKeyRotation.java)

```diff
diff --git a/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestSigningKeyRotation.java b/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestSigningKeyRotation.java
index 2c6624fa0..dc1991d81 100644
--- a/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestSigningKeyRotation.java
+++ b/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestSigningKeyRotation.java
@@ -2,7 +2,6 @@ package net.openid.conformance.openid.client.config;
 
 import net.openid.conformance.openid.client.AbstractOIDCCClientTest;
 import net.openid.conformance.testmodule.PublishTestModule;
-import net.openid.conformance.testmodule.TestFailureException;
 import net.openid.conformance.variant.ClientRegistration;
 
 import jakarta.servlet.http.HttpServletResponse;
@@ -116,7 +115,7 @@ public class OIDCCClientTestSigningKeyRotation extends AbstractOIDCCClientTest {
 			return handleDiscoveryEndpointRequest();
 
 		} else {
-			throw new TestFailureException(getId(), "Got unexpected HTTP call to " + path);
+			return reportUnexpectedHttpRequest(path, env.getObject(requestId));
 		}
 	}
 

```

### `tests/rp/fapi2-message-signing.spec.ts#fapi2-security-profile-final-client-test-happy-path-no-mtls-endpoint-aliases`

[fapi2spfinal/FAPI2SPFinalClientTestHappyPathNoMtlsEndpointAliases.java](https://gitlab.com/openid/Conformance-suite/-/blob/dd82c6d92fab7251432e03aeb01686e490c3dcf1/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalClientTestHappyPathNoMtlsEndpointAliases.java)

```diff
diff --git a/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalClientTestHappyPathNoMtlsEndpointAliases.java b/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalClientTestHappyPathNoMtlsEndpointAliases.java
index 733a2c587..8e110319e 100644
--- a/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalClientTestHappyPathNoMtlsEndpointAliases.java
+++ b/src/main/java/net/openid/conformance/fapi2spfinal/FAPI2SPFinalClientTestHappyPathNoMtlsEndpointAliases.java
@@ -5,6 +5,8 @@ import net.openid.conformance.condition.as.SetParEndpointToMtlsParEndpoint;
 import net.openid.conformance.condition.as.SetTokenEndpointToMtlsTokenEndpoint;
 import net.openid.conformance.condition.as.SetUserinfoEndpointToMtlsUserinfoEndpoint;
 import net.openid.conformance.testmodule.PublishTestModule;
+import net.openid.conformance.variant.FAPI2FinalOPProfile;
+import net.openid.conformance.variant.VariantNotApplicable;
 
 @PublishTestModule(
 	testName = "fapi2-security-profile-final-client-test-happy-path-no-mtls-endpoint-aliases",
@@ -20,6 +22,7 @@ import net.openid.conformance.testmodule.PublishTestModule;
 		"waitTimeoutSeconds"
 	}
 )
+@VariantNotApplicable(parameter = FAPI2FinalOPProfile.class, values = { "connectid_au" })
 public class FAPI2SPFinalClientTestHappyPathNoMtlsEndpointAliases extends FAPI2SPFinalClientTestHappyPath {
 
 	@Override

```
