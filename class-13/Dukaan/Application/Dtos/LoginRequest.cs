namespace Dukaan.Application.Dtos;

public record MerchantLoginRequest(
    string Email,
    string Password
);

public record LoginResponse(
    string Token,
    DateTime Expiration
);