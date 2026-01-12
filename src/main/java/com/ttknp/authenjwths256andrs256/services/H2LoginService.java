package com.ttknp.authenjwths256andrs256.services;

import com.ttknp.authenjwths256andrs256.configuration.custom_jwt.JwtService;
import com.ttknp.authenjwths256andrs256.entities.business.User;
import com.ttknp.authenjwths256andrs256.entities.register.LoginModel;
import com.ttknp.authenjwths256andrs256.entities.register.LoginRequest;
import com.ttknp.authenjwths256andrs256.entities.register.LoginResponse;
import com.ttknp.authenjwths256andrs256.helpers.auth.UsefulAuthHelper;
import io.jsonwebtoken.JwtBuilder;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.PropertySource;
import org.springframework.core.env.Environment;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import java.security.PrivateKey;

@Service
@PropertySource("classpath:info/hs256_secret_key.properties")
public class H2LoginService {

    private static final Logger log = LoggerFactory.getLogger(H2LoginService.class);
    private final JdbcTemplate jdbcTemplate;
    private final JwtService jwtService;
    private final ResourceLoader resourceLoader;
    private final Environment environment;
    private final String[] sqlLogin = {
            "select count(*) from h2_school.users as u where u.email = ?",
            "select * from h2_school.users as u where u.email = ?"
    };

    @Autowired
    public H2LoginService(JdbcTemplate jdbcTemplate, JwtService jwtService, ResourceLoader resourceLoader, Environment environment) {
        this.jdbcTemplate = jdbcTemplate;
        this.jwtService = jwtService;
        this.resourceLoader = resourceLoader;
        this.environment = environment;
    }

    @PostConstruct
    public void init() {
        initPublicKey();
        // initSecretKey();
    }

    // For auth PS256
    public void initPublicKey() {
        PrivateKey privateKey;
        // Load the private key from the resources folder on application start
        Resource resource = resourceLoader.getResource("classpath:ssl/private2048.pem");
        try {
            privateKey = UsefulAuthHelper.getPrivateKey(resource.getFile());
        } catch (Exception e) {
            log.debug("could not load private key");
            throw new RuntimeException(e);
        }
        jwtService.setPs256PrivateKey(privateKey);
    }

    // For auth HS256
    public void initSecretKey() {
        String secretKey = environment.getProperty("hs256jwt.secret.key");
        jwtService.setHS256secretKey(secretKey);
    }

    // For auth HS256
    public LoginResponse loginJWTHS256(LoginRequest loginRequest) {
        String selectCount = sqlLogin[0];
        String selectOne = sqlLogin[1];
        LoginResponse loginResponse = new LoginResponse(null, null, null);
        if (executeQueryForObject(selectCount,Integer.class,loginRequest.username()) > 0) {
            User userByUsername = executeQueryForObject(
                    selectOne,
                    (resultSet, rowNum) -> new User(resultSet.getInt("id"), resultSet.getString("fullname"), resultSet.getString("password"), resultSet.getString("email"), resultSet.getString("authorities")),
                    loginRequest.username()
            );
            log.debug("userByUsername : {}", userByUsername);
            if (userByUsername.id() != null) {
                LoginModel loginModel = new LoginModel("Admin", null, null, userByUsername.fullname(), null, userByUsername.email(), userByUsername.authorities());
                if (UsefulAuthHelper.validatePasswordStringWithPasswordBCrypt(loginRequest.password(), userByUsername.password())) { // check password string with password bcrypt from database
                    log.debug("logged in");
                    JwtBuilder jwtBuilder = jwtService.generateHS256Token(null, loginModel); /// Generate token and set all details as claims,issue&expired token,... by LoginModel
                    loginResponse = new LoginResponse(null, jwtBuilder.compact(), null);
                }
            }
        }
        return loginResponse;
    }

    // For auth PS256
    public LoginResponse loginJWTRS256(LoginRequest loginRequest) {
        String selectCount = sqlLogin[0];
        String selectOne = sqlLogin[1];
        LoginResponse loginResponse = new LoginResponse(null, null, null);
        if (executeQueryForObject(selectCount,Integer.class,loginRequest.username()) > 0) {
            User userByUsername = executeQueryForObject(
                    selectOne,
                    (resultSet, rowNum) -> new User(resultSet.getInt("id"), resultSet.getString("fullname"), resultSet.getString("password"), resultSet.getString("email"), resultSet.getString("authorities")),
                    loginRequest.username()
            );
            log.debug("userByUsername : {}", userByUsername);
            if (userByUsername.id() != null) {
                LoginModel loginModel = new LoginModel("Admin", null, null, userByUsername.fullname(), null, userByUsername.email(), userByUsername.authorities());
                if (UsefulAuthHelper.validatePasswordStringWithPasswordBCrypt(loginRequest.password(), userByUsername.password())) { // check password string with password bcrypt from database
                    log.debug("logged in");
                    JwtBuilder jwtBuilder = jwtService.generateRS256Token(null, loginModel); /// Generate token and set all details as claims,issue&expired token,... by LoginModel
                    loginResponse = new LoginResponse(null, jwtBuilder.compact(), null);
                }
            }
        }
        return loginResponse;
    }


    private <T> T executeQueryForObject(String sql, RowMapper<T> rowMapper, Object... params) {
        return this.jdbcTemplate.queryForObject(sql, rowMapper, params);
    }

    private <U> U executeQueryForObject(String sql, Class<U> aClass, Object... params) {
        return this.jdbcTemplate.queryForObject(sql, aClass, params);
    }


}
