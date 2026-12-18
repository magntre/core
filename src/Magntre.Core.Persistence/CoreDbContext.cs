using Microsoft.EntityFrameworkCore;

namespace Magntre.Core.Persistence;

public sealed class CoreDbContext(DbContextOptions<CoreDbContext> options) : DbContext(options);
