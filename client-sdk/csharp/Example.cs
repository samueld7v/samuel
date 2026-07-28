using System;
using System.Threading.Tasks;
using KeyAuth;

class Example
{
    static async Task Main(string[] args)
    {
        var client = new KeyAuthClient("http://localhost:3000/api", "sua-api-key-aqui");

        Console.Write("Digite sua chave: ");
        string key = Console.ReadLine();

        var result = await client.Authenticate(key);

        if (result.ok)
        {
            Console.WriteLine("=== AUTENTICADO COM SUCESSO ===");
            Console.WriteLine($"Plano: {result.planType}");
            Console.WriteLine($"Expira: {result.expiresAt}");
            Console.WriteLine($"Token: {result.sessionToken?.Substring(0, 20)}...");

            var verify = await client.VerifySession();
            Console.WriteLine($"Sessão válida: {verify.valid}");

            if (verify.valid)
            {
                Console.WriteLine($"Tempo restante: {verify.timeLeftMs / 1000}s");
            }
        }
        else
        {
            Console.WriteLine($"FALHA NA AUTENTICAÇÃO: {result.error}");
        }

        Console.ReadKey();
    }
}
