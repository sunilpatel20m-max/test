import asyncio
from spam import GloryFarmer
import json
import os

account_ind_path = r"c:\Users\SKY\Desktop\glory\fix glory\GUILD-BOOST\account_ind.json"
with open(account_ind_path, "r", encoding="utf-8") as f:
    accounts = json.load(f)

# Use the first account as leader
acc = accounts[0]
print(f"Testing Leader: {acc['uid']}")

bot = GloryFarmer(acc['uid'], acc['password'], region='IND', is_leader=True, team_members=[])
bot.connect()
