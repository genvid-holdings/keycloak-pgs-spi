package com.genvid.keycloak.auth.device;

import org.apache.james.mime4j.stream.Event;
import org.keycloak.authentication.AuthenticationFlowException;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.authorization.util.Tokens;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.AuthenticationFlowBindings;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.AuthenticationFlowResolver;
import org.keycloak.protocol.AuthorizationEndpointBase;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.grants.device.DeviceGrantType;
import org.keycloak.protocol.oidc.grants.device.endpoints.DeviceEndpoint;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.resources.LoginActionsService;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.TokenUtil;

import javax.ws.rs.ForbiddenException;
import javax.ws.rs.GET;
import javax.ws.rs.NotAuthorizedException;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.client.ClientBuilder;
import javax.ws.rs.client.WebTarget;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import javax.ws.rs.QueryParam;
import java.util.HashMap;
import java.util.Map;
import java.util.List;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.StringJoiner;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

/**
 * {@code
 * curl -v http://localhost:8081/auth/realms/demo/simple-resource/ping | jq -C .
 * }
 */
public class SimpleRealmResource extends AuthorizationEndpointBase {

  private final KeycloakSession session;
  private final AccessToken token;

  public SimpleRealmResource(KeycloakSession session, EventBuilder event) {
    super(session, event);
    this.session = session;
    this.token = Tokens.getAccessToken(session);
  }

  @GET
  @Path("device")
  @Produces(MediaType.APPLICATION_JSON)
  public Response device(@QueryParam("pgs_player_id") String pgs_player_id,
      @QueryParam("client_id") String client_id,
      @QueryParam("scope") String scope,
      @QueryParam("redirect_uri") String redirect_uri,
      @QueryParam("state") String state,
      @QueryParam("response_mode") String response_mode,
      @QueryParam("nonce") String nonce,
      @QueryParam("response_type") String response_type,
      @QueryParam("code_challenge") String code_challenge,
      @QueryParam("code_challenge_method") String code_challenge_method) {
    KeycloakContext context = session.getContext();
    RealmModel realm = context.getRealm();
    ClientModel clientModel = realm.getClientByClientId("demoapp-public");
    System.out.println("PGS In ping");
    EventBuilder event = new EventBuilder(realm, session, context.getConnection());

    HttpClient httpClient = HttpClient.newHttpClient();
    Map<String, String> requestBodyParams = new HashMap<>();
    requestBodyParams.put("pgs_player_id", pgs_player_id);
    requestBodyParams.put("client_id", client_id);
    requestBodyParams.put("code_challenge", code_challenge);
    requestBodyParams.put("code_challenge_method", code_challenge_method);
    requestBodyParams.put("redirect_uri",
        "http://localhost:8080/realms/MILE/auth-custom/callback");
    // requestBodyParams.put("redirect_uri", redirect_uri);
    requestBodyParams.put("response_type", response_type);
    requestBodyParams.put("state", state);
    requestBodyParams.put("response_mode", response_mode);
    requestBodyParams.put("scope", "openid");
    requestBodyParams.put("nonce", nonce);

    String requestBody = buildRequestBody(requestBodyParams);
    String endpoint = "http://localhost:8080/realms/MILE/protocol/openid-connect/auth";
    endpoint = appendQueryParameters(endpoint, requestBodyParams);

    HttpRequest request = HttpRequest.newBuilder()
        .uri(URI.create(endpoint))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(requestBody))
        .build();

    // Send the request and handle the response
    try {
      String response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
      System.out.println("StatusCode" + response.statusCode());
      if (response.statusCode() == 302) {
        // Successful response
        String newLocation = response.headers().firstValue("Location");
        System.out.println("newLocation: " + newLocation);
        return Response.status(302)
            .entity(response.body())
            .header("Content-Type", "application/json") // Set appropriate headers
            .build();
      } else {
        System.err.println("Error: " + response.statusCode() + ", " + response.body());
        return Response.serverError().build();
      }
    } catch (Exception e) {
      e.printStackTrace();
    } finally {
      httpClient = null;
    }
    return null;
  }

  @GET
  @Path("callback")
  @Produces(MediaType.APPLICATION_JSON)
  public Response callback(@QueryParam("code") String code) {
    System.err.println("Callback!!!: " + code);

    return Response.ok("callback").build();
  }

  private static String appendQueryParameters(String url, Map<String, String> params) {
    StringJoiner sj = new StringJoiner("&");
    for (Map.Entry<String, String> entry : params.entrySet()) {
      sj.add(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8) + "="
          + URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
    }
    return url + "?" + sj.toString();
  }

  private static String buildRequestBody(Map<String, String> params) {
    StringJoiner sj = new StringJoiner("&");
    for (Map.Entry<String, String> entry : params.entrySet()) {
      sj.add(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8) + "="
          + URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
    }
    return sj.toString();
  }

  private boolean authenticate(ClientModel clientModel) {
    KeycloakContext context = session.getContext();

    RealmModel realm = context.getRealm();
    String clientFlow = clientModel.getAuthenticationFlowBindingOverride(AuthenticationFlowBindings.BROWSER_BINDING);
    AuthenticationSessionModel authSession = createAuthenticationSession(clientModel, clientFlow);
    UserModel existingUser = session.users().getUserById(realm, "40255e3d-008c-4ed3-8977-37f014237f35");
    authSession.setAuthenticatedUser(existingUser);

    Response response = handleBrowserAuthenticationRequest(authSession,
        new OIDCLoginProtocol(session, realm, session.getContext().getUri(), headers, event),
        false, false);
    System.out.println("status " + response.getStatus());

    return (response.getStatus() == 302 || response.getStatus() == 200);
  }
}