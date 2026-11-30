package org.owasp.webgoat;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

@SpringBootTest(
    classes = org.owasp.webgoat.server.StartWebGoat.class,
    webEnvironment = SpringBootTest.WebEnvironment.MOCK
)
public class NegativeSecurityTests {

    @Autowired
    private WebApplicationContext context;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        this.mockMvc = MockMvcBuilders
                .webAppContextSetup(context)
                .build();
    }

    @Test
    @DisplayName("1. Autenticacion: sin sesion activa no debe retornar 200OK")
    void testUnauthenticatedAccessDenied() throws Exception {
        MvcResult result = mockMvc
                .perform(get("/WebGoat/service/user.mvc"))
                .andReturn();

        int status = result.getResponse().getStatus();
        // Control verificado: acceso sin autenticacion debe ser denegado (no 200)
        assertTrue(status != 200,"FALLO: El endpoint retorno 200 sin autenticacion. " +
            "Control de autenticacion ausente. Status obtenido: " + status);
    }

    @Test
    @DisplayName("2. Autorizacion: ruta admin sin privilegios no debe retornar 200 OK")
    void testUnauthorizedAccessDenied() throws Exception {
        MvcResult result = mockMvc
                .perform(get("/admin/users"))
                .andReturn();

        int status = result.getResponse().getStatus();
        // Control verificado: acceso a recursos admin sin rol adecuado debe ser bloqueado
        assertTrue(status != 200,
            "FALLO: El endpoint admin retorno 200 sin autorizacion. " +
            "Control de autorizacion ausente. Status obtenido: " + status);
    }

    @Test
    @DisplayName("3. Validacion de entradas: payload malformado no debe retornar 200 OK")
    void testMalformedPayloadRejected() throws Exception {
        // JSON con tipos incorrectos y valores fuera de rango
        String malformedJson = "{\"userId\": \"no-es-numero\", \"amount\": -999999}";

        MvcResult result = mockMvc
                .perform(post("/WebGoat/service/profile.mvc")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(malformedJson))
                .andReturn();

        int status = result.getResponse().getStatus();
        // Control verificado: validacion de entrada debe rechazar payloads invalidos
        assertTrue(status != 200,
            "FALLO: El endpoint acepto un payload malformado con200 OK. " +
            "Control de validacion de entradas ausente. Status obtenido: " + status);
    }

    @Test
    @DisplayName("4. Manejo de errores: respuesta de error no debe contener stack trace interno")
    void testErrorResponseDoesNotLeakInternals() throws Exception {
        MvcResult result = mockMvc
                .perform(get("/WebGoat/endpoint-inexistente-xyz123"))
                .andReturn();

        String body = result.getResponse().getContentAsString();

        // Control verificado: el manejador de errores no debe exponer detalles internos
        assertFalse(body.contains("Exception in thread"),
            "FALLO: La respuesta contiene 'Exception in thread' — stack trace expuesto.");assertFalse(body.contains("at org.springframework"),
            "FALLO: La respuesta contiene trazas de Spring — informacion interna expuesta.");
        assertFalse(body.contains("java.lang."),
            "FALLO: La respuesta contiene referencias a clases Java internas.");
    }
}