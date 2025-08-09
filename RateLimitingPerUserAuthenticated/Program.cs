using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();

var jwtSettings = new JwtSettings(
    Issuer: builder.Configuration["Jwt:Issuer"] ?? "api.example.com",
    Audience: builder.Configuration["Jwt:Audience"] ?? "api.users",
    SecretKey: builder.Configuration["Jwt:SecretKey"] ?? "your-256-bit-secret-key-at-least-32-chars",
    ExpireMinutes: builder.Configuration.GetValue<int>("Jwt:ExpireMinutes", 30)
);

builder.Services.AddSingleton(jwtSettings);

builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        ValidIssuer = jwtSettings.Issuer,
        ValidAudience = jwtSettings.Audience,
        IssuerSigningKey = new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(jwtSettings.SecretKey))
    };
});

builder.Services.AddAuthorization();

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.AddFixedWindowLimiter("fixed", cfg =>
    {
        cfg.PermitLimit = 5;
        cfg.Window = TimeSpan.FromMinutes(1);
    });

    options.AddPolicy("per-user", context =>
    {
        var userId = context.User?.FindFirst("sub")?.Value;

        if (string.IsNullOrEmpty(userId))
        {
            userId = context.Connection.RemoteIpAddress?.ToString();
            if(string.IsNullOrEmpty(userId))
            {
                userId = "unknown";
            }

            return RateLimitPartition.GetTokenBucketLimiter(
                partitionKey: userId,
                factory: _ => new TokenBucketRateLimiterOptions
                {
                    TokenLimit = 10,
                    QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                    QueueLimit = 2,
                    ReplenishmentPeriod = TimeSpan.FromSeconds(10),
                    TokensPerPeriod = 5,
                    AutoReplenishment = true
                });
        }

        return RateLimitPartition.GetTokenBucketLimiter(
            partitionKey: userId,
            factory: _ => new TokenBucketRateLimiterOptions
            {
                TokenLimit = 30,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = 5,
                ReplenishmentPeriod = TimeSpan.FromSeconds(5),
                TokensPerPeriod = 10,
                AutoReplenishment = true
            });

        //return RateLimitPartition.GetFixedWindowLimiter
        //(
        //    "anonymous",
        //    _ => new FixedWindowRateLimiterOptions
        //    {
        //        PermitLimit = 5,
        //        Window = TimeSpan.FromMinutes(1),
        //    }
        //);
    });

    options.OnRejected = async (context, cancellationToken) =>
    {
        //context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        //await context.HttpContext.Response.WriteAsync("Too many requests. Please try again later.", cancellationToken);
        if(context.Lease.TryGetMetadata(MetadataName.RetryAfter, out TimeSpan retryAfter))
        {
            context.HttpContext.Response.Headers.RetryAfter = retryAfter.TotalSeconds.ToString();

            ProblemDetailsFactory problemDetailsFactory = context.HttpContext.RequestServices
            .GetRequiredService<ProblemDetailsFactory>();

            ProblemDetails problemDetails = problemDetailsFactory
            .CreateProblemDetails(
                context.HttpContext,
                statusCode: StatusCodes.Status429TooManyRequests,
                "Too many requests",
                detail: $"You have exceeded the allowed number of requests. Please try again after {retryAfter.TotalSeconds} seconds."
                );

            await context.HttpContext.Response.WriteAsJsonAsync(problemDetails, cancellationToken);
        }
    };
});

builder.Services.AddOpenApi();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

app.UseHttpsRedirection();

app.MapPost("/token", (LoginRequest request, IServiceProvider serviceProvider) =>
{
    var jwtSettings = serviceProvider.GetRequiredService<JwtSettings>();

    if (request.Username != "admin" && request.Password != "password")
        return Results.Unauthorized();

    var claims = new List<Claim>
    {
        new Claim(ClaimTypes.NameIdentifier, "user-12345"),
        new Claim(ClaimTypes.Name, request.Username),
        new Claim(ClaimTypes.Role, "User"),
        new Claim("sub", "user-12345") // This is the subject claim
    };
    
    var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSettings.SecretKey));
    var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

    var token = new JwtSecurityToken(
        issuer: jwtSettings.Issuer,
        audience: jwtSettings.Audience,
        claims: claims,
        expires: DateTime.UtcNow.AddMinutes(jwtSettings.ExpireMinutes),
        signingCredentials: credentials);

    var tokenString = new JwtSecurityTokenHandler().WriteToken(token);

    return Results.Ok(new 
    { 
        token = tokenString,
        expires_in = jwtSettings.ExpireMinutes * 60
    });
}).DisableRateLimiting();

app.MapGet("/protected", (HttpContext context) =>
{
    var userId = context.User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? "anonymous";
    var username = context.User.FindFirst(ClaimTypes.Name)?.Value ?? "guest";

    return Results.Ok(new
    {
        Message = $"Hello {username}, you accessed protected resource!",
        UserId = userId,
        Timestamp = DateTime.UtcNow
    });
})
.RequireAuthorization()
.RequireRateLimiting("per-user");

app.MapGet("/me", (ClaimsPrincipal user) =>
{
    if (user.Identity?.IsAuthenticated != true)
        return Results.Unauthorized();

    return Results.Ok(new
    {
        UserId = user.FindFirst(ClaimTypes.NameIdentifier)?.Value,
        Username = user.FindFirst(ClaimTypes.Name)?.Value,
        Roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value),
        Claims = user.Claims.Select(c => new { c.Type, c.Value })
    });
})
.RequireAuthorization()
.RequireRateLimiting("per-user");

app.MapGet("/public", () => Results.Ok("This is a public endpoint"));

app.MapControllers();

app.Run();

public record JwtSettings(string Issuer, string Audience, string SecretKey, int ExpireMinutes);
public record LoginRequest(string Username, string Password);