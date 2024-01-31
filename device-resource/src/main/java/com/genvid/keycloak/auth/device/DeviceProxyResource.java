package com.genvid.keycloak.auth.device;

import org.jboss.logging.Logger;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.keycloak.models.KeycloakSession;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.UriInfo;
import javax.ws.rs.Produces;
import javax.ws.rs.Consumes;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import javax.ws.rs.core.Form;
import javax.ws.rs.QueryParam;
import javax.ws.rs.HeaderParam;
import javax.ws.rs.FormParam;
import java.util.HashMap;
import java.util.Map;
import java.net.URI;
import java.util.StringJoiner;
import java.util.Optional;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.lang.InterruptedException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.core.JsonProcessingException;


/**
 * {@code
 * curl -v http://localhost:8081/auth/realms/demo/simple-resource/ping | jq -C .
 * }
 */ 
public class DeviceProxyResource {

  private static final Logger LOG = Logger.getLogger(DeviceProxyResource.class);
  @Context
  private UriInfo uriInfo;

  public DeviceProxyResource(KeycloakSession session) {
  }

  public static class AuthDeviceResponse {
    public String redirect_uri;
  }

  @POST
  @Path("device")
  @Produces(MediaType.APPLICATION_JSON)
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  public Response deviceFlowWithPGS(
      @Context UriInfo uriInfo,
      @HeaderParam("Origin") String request_origin,
      @FormParam("pgs_player_id") String pgs_player_id,
      @FormParam("client_id") String client_id,
      @FormParam("scope") String scope,
      @FormParam("redirect_uri") String redirect_uri,
      @FormParam("state") String state,
      @FormParam("response_mode") String response_mode,
      @FormParam("nonce") String nonce,
      @FormParam("response_type") String response_type,
      @FormParam("code_challenge") String code_challenge,
      @FormParam("code_challenge_method") String code_challenge_method) {

    LOG.debug("Device flow SPI called");
    this.uriInfo = uriInfo;

    String baseUri = uriInfo.getBaseUri().toString();

    Map<String, String> requestBodyParams = new HashMap<>();

    if (pgs_player_id != null) {
      requestBodyParams.put("pgs_player_id", pgs_player_id);
      LOG.debugf("PlayerID supplied, will try silent login %s", pgs_player_id);
    } else {
      LOG.debug("No player ID. Will fall back to Device Flow");
    }
    if (client_id != null) {
      requestBodyParams.put("client_id", client_id);
    }
    if (code_challenge != null) {
      requestBodyParams.put("code_challenge", code_challenge);
    }
    if (code_challenge_method != null) {
      requestBodyParams.put("code_challenge_method", code_challenge_method);
    }
    if (state != null) {
      requestBodyParams.put("state", state);
    }
    if (response_mode != null) {
      requestBodyParams.put("response_mode", response_mode);
    }
    if (response_type != null) {
      requestBodyParams.put("response_type", response_type);
    }
    if (scope != null) {
      requestBodyParams.put("scope", nonce);
    }    
    if (nonce != null) {
      requestBodyParams.put("nonce", nonce);
    }
    if (redirect_uri != null) {
      requestBodyParams.put("nonce", redirect_uri);
    }

    requestBodyParams.put("fail_request_if_pgs_fails", "1");

    if (pgs_player_id != null) {
      try {
        HttpResponse<String> responseFromPGS = this.sendPGSLoginRequest(requestBodyParams);
        if (responseFromPGS != null) {
          Response response = sendPGSLoginResponseOnSuccess(responseFromPGS, request_origin);
          if (response != null) {
            // if we successfully sent a request to PGS and were able to process the response
            // then send the response to the caller
            // Otherwise, continue with the device flow with UI
            return response;
          }
        }
      } catch (Exception e) {
        // PGS flow threw an exception. Continue with Device Flow.
        System.out.println("Exception sending to PGS. Falling back on Device Flow: " + e.getMessage());
        LOG.warnf("Exception sending to PGS. Falling back on Device Flow: %s", e.getMessage());
      }
    }

    try {
        HttpResponse<String> deviceFlowResponse = sendDeviceFlowRequest(requestBodyParams);
        return sendDeviceFlowResponse(deviceFlowResponse, request_origin);
    } catch (Exception e) {
      LOG.errorf("Exception when initiating DeviceFlow: " + e.getMessage());
      return Response.status(500).entity("Failed device flow").build();
    }
  }

  private Response sendPGSLoginResponseOnSuccess(HttpResponse<String> response, String request_origin)
      throws JsonProcessingException {
    if (response.statusCode() != 302) {
      // Cannot proceed if PGS authenticator did not respond with success
      LOG.infof("PGS response code is not 302 %s", response.statusCode());
      return null;
    }
    Optional<String> location = response.headers().firstValue("Location");
    if (!location.isPresent() || location.get().isEmpty()) {
      LOG.info("location not supplied 302");
      return null;
    }

    AuthDeviceResponse resp = new AuthDeviceResponse();
    resp.redirect_uri = location.get();
    ObjectMapper objectMapper = new ObjectMapper();
    String json = objectMapper.writeValueAsString(resp);
    LOG.info("Returning 200, PGS succeeded");
    return Response.status(200)
        .entity(json)
        .header("Content-Type", "application/json")
        .header("Access-Control-Allow-Origin", "*")
        .build();
  }

  private Response sendDeviceFlowResponse(HttpResponse<String> httpResponse, String request_origin)
      throws JsonProcessingException {
    int statusCode = httpResponse.statusCode();
    System.out.println("Device Flow status " + statusCode);
    String responseBody = httpResponse.body();
    System.out.println("Device Flow body " + responseBody);
    Response.ResponseBuilder responseBuilder = Response.status(statusCode);

      // Set the response entity (body)
    if (responseBody != null) {
        responseBuilder.entity(responseBody);
    }
    responseBuilder.header("Access-Control-Allow-Origin", "*");
    return responseBuilder.build();
  }

  private HttpResponse<String> sendPGSLoginRequest(Map<String, String> requestBodyParams)
      throws IOException, InterruptedException {
    String requestBody = buildRequestBody(requestBodyParams);
    String baseUri = uriInfo.getBaseUri().toString();

    String endpoint = baseUri + "/realms/MILE/protocol/openid-connect/auth";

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

  private HttpResponse<String> sendDeviceFlowRequest(Map<String, String> requestBodyParams)
      throws IOException, InterruptedException {
    String requestBody = buildRequestBody(requestBodyParams);
    String baseUri = uriInfo.getBaseUri().toString();
    String endpoint = baseUri + "/realms/MILE/protocol/openid-connect/auth/device";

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
