package com.ttknp.authenjwths256andrs256.configuration.custom_jwt;

import com.ttknp.authenjwths256andrs256.entities.register.LoginModel;
import com.ttknp.authenjwths256andrs256.helpers.auth.UsefulAuthHelper;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.SignatureException;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.PropertySource;
import org.springframework.core.env.Environment;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;
import java.security.PublicKey;
import java.util.Map;

/**
    The JwtRequestFilter extends the Spring Web Filter OncePerRequestFilter class.
    For any incoming request this Filter class gets executed.
    It checks if the request has a valid JWT idToken.
    If it has a valid JWT Token then it sets the Authentication in the context,
    to specify that the current user is authenticated.
 */
@Component
@PropertySource("classpath:info/hs256_secret_key.properties")
public class JwtRequestFilter extends OncePerRequestFilter { // Here, this filter class extends the OncePerRequestFilter class to guarantee(v. รับประกัน) a single execution per request.

    private static final Logger log = LoggerFactory.getLogger(JwtRequestFilter.class);
    private final JwtService jwtService;
    private final ResourceLoader resourceLoader;
    private final Environment environment;

    @Autowired
    public JwtRequestFilter(JwtService jwtService,ResourceLoader resourceLoader,Environment environment) {
        this.jwtService = jwtService;
        this.resourceLoader = resourceLoader;
        this.environment = environment;
    }

    @PostConstruct
    public void init() {
        initPublicKey();
        // initSecretKey();
    }

    public void initPublicKey() {
        PublicKey publicKey;// Load the private key from the resources folder on application start
        Resource resource = resourceLoader.getResource("classpath:ssl/public2048.pem");
        try {
            publicKey = UsefulAuthHelper.getPublicKey(resource.getFile());
        } catch (Exception e) {
            log.debug("Could not load public key");
            throw new RuntimeException(e);
        }
        jwtService.setPs256PublicKey(publicKey);
    }

    public void initSecretKey() {
        String secretKey = environment.getProperty("hs256jwt.secret.key");
        jwtService.setHS256secretKey(secretKey);
    }


    // Do every time in security's api your custom filter's doFilterInternal method will still be executed even after you configure permitAll() for specific endpoints.
    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String token = request.getHeader("Authorization");
        Map<String, Object> user = null;
        Claims claims = null;
        if (token != null) {
            if (token.startsWith("Bearer ")) {
                token = token.substring(7); // split Bearer // idToken = idToken.split(" ")[1]; same
                try {
                    claims = jwtService.getClaimsFromRS256Token(token);
                    // claims = jwtService.getClaimsFromHS256Token(token);
                    try {
                        user = UsefulAuthHelper.convertObjectToMap(claims.get("user"));
                    } catch (IllegalAccessException e) {
                        throw new RuntimeException(e);
                    }
                    log.debug("user :  {}", user);
                } catch (SignatureException | ExpiredJwtException e) {
                    StringBuilder stringBuilder = getErrorStringBuilder(request, e, 403, "Error while parsing idToken");
                    response.setStatus(403);
                    response.setContentType("application/json");
                    response.setCharacterEncoding("UTF-8");
                    response.getWriter().print(stringBuilder);
                    response.getWriter().flush();
                    return;
                }
                //
                String username = "";
                String email = "";
                String role = "";
                String createBy = "";
                username = (String) user.get("username");
                email = (String) user.get("email");
                role = (String) user.get("role");
                createBy = (String) user.get("createBy");
                //
                LoginModel loginModel = new LoginModel(createBy, null, null, username, null, email, role);
                log.debug("authenticating user : {}", loginModel);
                // *** JwtAuthenticateToken very useful with abs class
                // abs class work will be a data after SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticateToken(loginModel,null,claims,idToken));
                // JwtAuthenticateToken authentication = new JwtAuthenticateToken(loginModel,null,claims,idToken);
                // can reduce
                SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticateToken(loginModel, null, claims, token));
            }
        }
        chain.doFilter(request, response); // keep continute req/res if you want your permitAll(...) working!
    }

    /**
     * @Override protected boolean shouldNotFilter(HttpServletRequest request) throws ServletException {
     * // Return true if the filter should NOT be applied
     * String servletPath = request.getServletPath();
     * return servletPath.equals("/api/login") || servletPath.startsWith("/test/login");
     * }
     */

    private static StringBuilder getErrorStringBuilder(HttpServletRequest request, Exception e, int status, String message) {
        StringBuilder stringBuilder = new StringBuilder();
        stringBuilder.append("{");
        stringBuilder.append("\"requestURL\": \"" + request.getRequestURL().toString() + "\",");
        stringBuilder.append("\"requestMethod\": \"" + request.getMethod() + "\",");
        stringBuilder.append("\"errorMessage\": \"" + e.getMessage() + "\",");
        stringBuilder.append("\"errorClassName\": \"" + e.getClass().getName() + "\",");
        stringBuilder.append("\"status\":" + status + ",");
        stringBuilder.append("\"message\": \"" + message + "\"");
        stringBuilder.append("}");
        return stringBuilder;
    }



}