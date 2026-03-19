import asyncio
import json
import os
import sys
from spam import get_tokens_for_region

async def main():
    print("[Test] Testing token generation for IND region...")
    # Clean up token file to force generation
    if os.path.exists("token_ind.json"):
        os.remove("token_ind.json")
        
    tokens = await get_tokens_for_region("IND")
    print(f"[Test] Result: Generated {len(tokens)} tokens.")
    if tokens:
        print(f"[Test] Sample: {tokens[0]['uid']} : {tokens[0]['token'][:30]}...")
    else:
        print("[Test] Error: No tokens generated. Check spam.py logs.")

if __name__ == "__main__":
    asyncio.run(main())
