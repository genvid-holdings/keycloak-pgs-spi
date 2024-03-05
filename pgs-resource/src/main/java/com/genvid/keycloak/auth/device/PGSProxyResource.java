package com.genvid.keycloak.auth.device;

import org.apache.http.HttpStatus;
import org.jboss.logging.Logger;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.keycloak.models.KeycloakSession;

import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.UriInfo;
import javax.ws.rs.Produces;
import javax.ws.rs.Consumes;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import javax.ws.rs.HeaderParam;
import javax.ws.rs.FormParam;
import javax.ws.rs.core.Response.ResponseBuilder;
import javax.ws.rs.core.Response.Status;

import java.util.HashMap;
import java.util.Map;
import java.net.URI;
import java.util.StringJoiner;
import java.util.Optional;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.core.JsonProcessingException;

import com.genvid.keycloak.auth.pgs.DynamoDBRequestSender;

/**
 * { @code curl -v http://localhost:8080/realms/MILE/auth-custom/device }.
 */
public class PGSProxyResource {

  private static final Logger LOG = Logger.getLogger(PGSProxyResource.class);
  @Context
  private UriInfo uriInfo;
  private static String mile = "MILE";
  private static String mileRealm = "/realms/" + mile;
  private static String authPath = "/protocol/openid-connect/auth";
  private DynamoDBRequestSender requestSender;

  public PGSProxyResource(KeycloakSession session) {
  }

  public static class AuthDeviceSuccessResponse {
    public String pgsAuthResponse;
  }

  public static class AuthDeviceFailureResponse {
    public String message;
    public String keycloakStatusCode;
  }

  @POST
  @Path("pgs")
  @Produces(MediaType.APPLICATION_JSON)
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  public Response pgs(
      @Context UriInfo uriInfo,
      @HeaderParam("Origin") String requestOrigin,
      @FormParam("access_token") String accessToken,
      @FormParam("pgs_player_id") String pgsPlayerId,
      @FormParam("pgs_auth_code") String pgsAuthCode,
      @FormParam("client_id") String clientId,
      @FormParam("scope") String scope,
      @FormParam("redirect_uri") String redirectUri,
      @FormParam("state") String state,
      @FormParam("response_mode") String responseMode,
      @FormParam("nonce") String nonce,
      @FormParam("response_type") String responseType,
      @FormParam("code_challenge") String codeChallenge,
      @FormParam("code_challenge_method") String codeChallengeMethod) {

    LOG.info("/pgs is called");
    this.uriInfo = uriInfo;

    Map<String, String> requestBodyParams = new HashMap<>();

    if (pgsPlayerId != null) {
      addParamToMap(requestBodyParams, "pgs_player_id", pgsPlayerId);
    } else {
      LOG.warn("PlayerID not supplied to pgs endpoint");
      return Response.status(Status.BAD_REQUEST)
          .header("Access-Control-Allow-Origin", requestOrigin)
          .entity("Missing PlayerID parameter")
          .build();
    }

    if (accessToken != null) {
      LOG.info("Access Token supplied. Will attempt linking for GPG");
    }

    addParamToMap(requestBodyParams, "client_id", clientId);
    addParamToMap(requestBodyParams, "pgs_auth_code", pgsAuthCode);
    addParamToMap(requestBodyParams, "code_challenge", codeChallenge);
    addParamToMap(requestBodyParams, "code_challenge_method", codeChallengeMethod);
    addParamToMap(requestBodyParams, "state", state);
    addParamToMap(requestBodyParams, "response_mode", responseMode);
    addParamToMap(requestBodyParams, "response_type", responseType);
    addParamToMap(requestBodyParams, "scope", scope);
    addParamToMap(requestBodyParams, "nonce", nonce);
    addParamToMap(requestBodyParams, "redirect_uri", redirectUri);
    addParamToMap(requestBodyParams, "fail_request_if_pgs_fails", "1");
    addParamToMap(requestBodyParams, "try_silent_auth", "true");
    addParamToMap(requestBodyParams, "access_token", accessToken);
    try {
      HttpResponse<String> responseFromPGS = this.sendPGSLoginRequest(requestBodyParams);
      if (responseFromPGS != null) {
        Response response = sendPGSLoginResponse(responseFromPGS, requestOrigin);
        if (response != null) {
          return response;
        }
      }
    } catch (Exception e) {
      // PGS flow threw an exception. Continue with Device Flow.
      LOG.warnf("Exception sending auth request from /pgs endpoint.", e.getMessage());
    }

    AuthDeviceFailureResponse resp = new AuthDeviceFailureResponse();
    resp.message = "PGS login failed with unknown error code.";
    ObjectMapper objectMapper = new ObjectMapper();
    String json = "";
    try {
      json = objectMapper.writeValueAsString(resp);
    } catch (Exception e) {
      json = resp.message;
    }

    return Response.status(Response.Status.OK)
        .header("Access-Control-Allow-Origin", requestOrigin)
        .entity(json)
        .build();
  }

  @POST
  @Path("pgs-unlink")
  @Produces(MediaType.APPLICATION_JSON)
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  public Response pgsUnlink(
      @Context UriInfo uriInfo,
      @HeaderParam("Origin") String requestOrigin,
      @FormParam("access_token") String accessToken,
      @FormParam("pgs_player_id") String pgsPlayerId,
      @FormParam("user_id") String userId,
      @FormParam("client_id") String clientId) {

    LOG.info("pgs-unlink called");
    this.uriInfo = uriInfo;
    String errorDescription = "";
    Response.Status status = Status.NO_CONTENT;

    try {
      if (pgsPlayerId != null && userId != null) {
        LOG.debugf("PlayerID and UserID supplied,  %s", pgsPlayerId, userId);

        ResourceTokenVerifier resourceTokenVerifier = new ResourceTokenVerifier(uriInfo.getBaseUri().toString());
        Boolean success = resourceTokenVerifier.inspectAccessTokenAndCheckUser(mile, accessToken, userId);
        if (!success) {
          errorDescription = "Request authentication failure.; ";
          status = Response.Status.FORBIDDEN;
        } else {
          DynamoDBRequestSender requestSender = new DynamoDBRequestSender("UserUnlink", 0);
          boolean unlinkSuccess = requestSender.removePlayerFromTable(pgsPlayerId);
          if (!unlinkSuccess) {
            errorDescription += "DynamoDB operation failure";
          }
        }
      } else {
        if (userId == null) {
          errorDescription += "Missing user_id";
        } else {
          errorDescription += "Missing pgs_player_id";
        }
        status = Status.BAD_REQUEST;
      }
      if (errorDescription != "") {
        LOG.warnf("Failed to unlink user %s from playerID %s. Reason: %d", userId, pgsPlayerId, errorDescription);
      } else {
        LOG.infof("Successfully unlinked playerID %s. %s.", userId, pgsPlayerId);
      }
    } catch (Exception e) {
      errorDescription += e.getMessage();
      LOG.errorf("Failed to unlink user %s from playerID %s. %s. Reason: ", userId, pgsPlayerId, errorDescription);
      status = Status.BAD_GATEWAY;
    }
    return Response.status(status)
        .header("Access-Control-Allow-Origin", requestOrigin)
        .entity(errorDescription)
        .build();
  }

  private void addParamToMap(Map<String, String> requestBodyParams, String paramName, String paramValue) {
    if (paramValue != null) {
      requestBodyParams.put(paramName, paramValue);
    }
  }

  private Response sendPGSLoginResponse(HttpResponse<String> response, String requestOrigin)
      throws JsonProcessingException {
    Optional<String> location = response.headers().firstValue("Location");
    ObjectMapper objectMapper = new ObjectMapper();
    ResponseBuilder respBuilder = Response.status(200)
        .header("Content-Type", "application/json")
        .header("Access-Control-Allow-Origin", requestOrigin);
    if (response.statusCode() != HttpStatus.SC_MOVED_TEMPORARILY
        || !location.isPresent()) {
      String message = "PGS authentication did not succeed. ";
      AuthDeviceFailureResponse resp = new AuthDeviceFailureResponse();
      resp.message = message;
      resp.keycloakStatusCode = Integer.toString(response.statusCode());
      LOG.info(message + resp.keycloakStatusCode);

      String json = objectMapper.writeValueAsString(resp);
      return respBuilder
          .entity(json)
          .build();
    }

    AuthDeviceSuccessResponse resp = new AuthDeviceSuccessResponse();
    resp.pgsAuthResponse = location.get();
    String json = objectMapper.writeValueAsString(resp);
    return respBuilder
        .entity(json)
        .build();
  }

  private HttpResponse<String> sendPGSLoginRequest(Map<String, String> requestBodyParams)
      throws IOException, InterruptedException {

    String requestBody = buildRequestBody(requestBodyParams);
    String baseUri = uriInfo.getBaseUri().toString();

    String endpoint = baseUri + mileRealm + authPath;

    endpoint = appendQueryParameters(endpoint, requestBodyParams);
    HttpClient httpClient = HttpClient.newHttpClient();

    HttpRequest request = HttpRequest.newBuilder()
        .uri(URI.create(endpoint))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(requestBody))
        .build();

    try {
      HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
      return response;
    } finally {
      httpClient = null;
    }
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
}
