using Microsoft.AspNetCore.Mvc;

namespace RateLimitingPerUserAuthenticated.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class PublicController : ControllerBase
    {
        [HttpGet]
        public IActionResult GetPublicResource()
        {
            return Ok("This is a public endpoint");
        }
    }
}
