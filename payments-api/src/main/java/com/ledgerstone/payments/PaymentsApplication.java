package com.ledgerstone.payments;

import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotBlank;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@SpringBootApplication
public class PaymentsApplication {
  public static void main(String[] args) {
    SpringApplication.run(PaymentsApplication.class, args);
  }
}

record PaymentRequest(
    @NotBlank String debitAccount,
    @NotBlank String creditAccount,
    @DecimalMin("0.01") BigDecimal amount,
    @NotBlank String rail) {}

@RestController
@RequestMapping("/v1/payments")
class PaymentsController {
  @PostMapping
  ResponseEntity<Map<String, Object>> submit(@Valid @RequestBody PaymentRequest req) {
    return ResponseEntity.accepted()
        .body(
            Map.of(
                "paymentId", UUID.randomUUID().toString(),
                "rail", req.rail(),
                "amount", req.amount(),
                "status", "PENDING_FRAUD_CHECK",
                "receivedAt", Instant.now().toString()));
  }
}
