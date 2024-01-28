package com.genvid.keycloak.auth.pgs;

import org.apache.james.mime4j.stream.Event;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.authorization.util.Tokens;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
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
    System.out.println("PGS In ping");
    EventBuilder event = new EventBuilder(realm, session, context.getConnection());

    String requestData = "client_id=demoapp-public";
    HttpClient httpClient = HttpClient.newHttpClient();

    HttpRequest request = HttpRequest.newBuilder()
        .uri(URI.create("http://localhost:8080/realms/MILE/protocol/openid-connect/auth/device"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(requestData))
        .build();

    // Send the request and handle the response
    try {
      HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

      if (response.statusCode() == 200) {
        // Successful response
        String accessToken = response.body();
        System.out.println("Access Token: " + accessToken);
        return Response.status(response.statusCode())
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
      // Close the client
      client = null;
    }
    return null;
  }
}
