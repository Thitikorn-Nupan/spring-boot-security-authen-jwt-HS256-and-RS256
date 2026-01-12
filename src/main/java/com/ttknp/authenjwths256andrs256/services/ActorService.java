package com.ttknp.authenjwths256andrs256.services;

import com.ttknp.authenjwths256andrs256.entities.business.Actor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import java.util.List;

@Service
public class ActorService {

    private final JdbcTemplate jdbcTemplate;

    @Autowired
    public ActorService(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<Actor> getActors() {
        String sqlData = "select * from h2_school.actors";
        return executeQuery(sqlData, (resultSet, rowNum) -> new Actor(resultSet.getString("aid"), resultSet.getString("full_name"), resultSet.getDate("born"), resultSet.getString("contact")));
    }

    private <T> List<T> executeQuery(String sql, RowMapper<T> rowMapper) {
        return jdbcTemplate.query(sql, rowMapper);
    }


}
