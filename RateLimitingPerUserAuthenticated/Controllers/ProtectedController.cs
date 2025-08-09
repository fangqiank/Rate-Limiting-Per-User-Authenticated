using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;

namespace RateLimitingPerUserAuthenticated.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class ProtectedController : ControllerBase
    {
        [HttpGet("resource")]
        public IActionResult GetProtectedResource()
        {
            var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? "anonymous";
            var username = User.FindFirst(ClaimTypes.Name)?.Value ?? "guest";

            return Ok(new
            {
                Message = $"Hello {username}, you accessed protected resource!",
                UserId = userId,
                Timestamp = DateTime.UtcNow
            });
        }


        [HttpGet("user-info")]
        public IActionResult GetUserInfo()
        {
            if (!User.Identity?.IsAuthenticated != true)
                return Unauthorized();

            return Ok(new
            {
                UserId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value,
                Username = User.FindFirst(ClaimTypes.Name)?.Value,
                Roles = User.FindAll(ClaimTypes.Role).Select(c => c.Value),
                Claims = User.Claims.Select(c => new { c.Type, c.Value })
            });
        }
    }
}
