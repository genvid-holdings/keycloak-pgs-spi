package com.genvid.keycloak.auth.pgs;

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
import java.util.HashMap;
import java.util.Map;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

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
  @Path("device-custom")
  @Produces(MediaType.APPLICATION_JSON)
  public Response device() {
    KeycloakContext context = session.getContext();
    RealmModel realm = context.getRealm();
    ClientModel clientModel = realm.getClientByClientId("demoapp-public");
    System.out.println("PGS In ping");
    EventBuilder event = new EventBuilder(realm, session, context.getConnection());
    try {
      if (authenticate(clientModel))
        return Response.ok("devicecode=123").build();
    } catch (AuthenticationFlowException error) {
      System.out.println("authenication exception ");
    }
    String requestData = "client_id=demoapp-public&redirect_uri=https%3A%2F%2Flocalhost%3A5173%2F&state=4e63553-8b6b-45c8-a654-e699e851f98c&response_mode=query&scope=openid&nonce%3D=a23876d3-81e4-47c9-833a-577b35a0cbf9&pgs_player_id=2&response_type=code";
    HttpClient httpClient = HttpClient.newHttpClient();

    HttpRequest request = HttpRequest.newBuilder()
        .uri(URI.create("http://localhost:8080/realms/MILE/protocol/openid-connect/auth"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(requestData))
        .build();

    // Send the request and handle the response
    try {
      HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
      System.out.println("StatusCode" + response.statusCode());
      if (response.statusCode() == 302) {
        // Successful response
        String accessToken = response.body();
        System.out.println("Response Data: " + accessToken);
        return Response.status(200)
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

  protected AuthenticationFlowModel getAuthenticationFlow(AuthenticationSessionModel authSession) {
    ClientModel client = authSession.getClient();
    System.out.println("client " + client);
    String clientFlow = client.getAuthenticationFlowBindingOverride(AuthenticationFlowBindings.BROWSER_BINDING);
    return authSession.getRealm().getAuthenticationFlowById(clientFlow);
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