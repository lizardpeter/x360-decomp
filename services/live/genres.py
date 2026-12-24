"""The genres and publishers of the games in catalogue.py.

The store's own filing is not archived. The genres are this project's: what each game is known to be,
under the numbers and names of the genre pages (DashGamesMPGenres*.xml, CategoryIds). A game can have
more than one; a game missing here is listed in the store but under no genre.

A title id's upper half is its publisher's two letters. Those of Xbox LIVE Arcade (XA), the Indie Games
(XU) and codes whose company is uncertain are left out.
"""

SYSTEM = 3000       # the category system genres belong to (Marketplace.Common.lua main.19)
EVERY_GAME = 3027   # the category the pages use for all games
NAMES = {3001: "Other", 3002: "Action & Adventure", 3005: "Family", 3006: "Fighting", 3007: "Music",
         3008: "Platformer", 3009: "Racing & Flying", 3010: "Role Playing", 3011: "Shooter",
         3012: "Strategy & Simulation", 3013: "Sports & Recreation", 3018: "Card & Board",
         3019: "Classics", 3022: "Puzzle & Trivia", 3028: "Kinect", 3029: "Avatar"}

GAMES = {number: games.split("|") for number, games in {
    3001: "Avatar Kinect|Kinect Fun Labs|EA SPORTS Season Ticket",
    3002: "Assassin's Creed|Assassin's Creed Brotherhood|Assassin's Creed II|Assassin's Creed Revelations|"
          "Batman: Arkham City|Crackdown|Dead Rising|Dead Rising 2|Dead Rising 2: Case West|"
          "Dead Rising 2: Case Zero|Dead Space|Dead Space 2|Dust: An Elysian Tail|Grand Theft Auto IV|"
          "Haunt|I Am Alive|Just Cause 2|Kinect Rush|Kinect Star Wars|Kinect: Disneyland Adventures|"
          "Kung Fu Panda|L.A. Noire|LEGO Batman|LEGO Harry Potter: Years 1-4|LEGO Indiana Jones|"
          "LEGO Indiana Jones 2|LEGO Pirates of the Caribbean|LEGO Star Wars III|"
          "LEGO Star Wars: The Complete Saga|Minecraft: Xbox 360 Edition|Ninja Gaiden II|PowerUp Heroes|"
          "Red Dead Redemption|Resident Evil 4|Resident Evil 5|Resident Evil 6|Saints Row|Saints Row 2|"
          "Saints Row IV|Saints Row: The Third|Splinter Cell: Blacklist|Splinter Cell: Conviction|"
          "Splinter Cell: Double Agent|Star Wars: The Force Unleashed II|The Amazing Spider-Man|"
          "The Walking Dead|The War of the Worlds|Voltron|Warp|Watch_Dogs|"
          "Alan Wake's American Nightmare|Castle Crashers",
    3005: "Banjo-Kazooie: Nuts & Bolts|Cars 2|Double Fine Happy Action Theater|El Chavo Kart|"
          "Family Game Night 4|Fantastic Pets|Kinect Adventures!|Kinect Joy Ride|Kinect Rush|"
          "Kinect: Disneyland Adventures|Kinectimals|Kung Fu Panda|LEGO Batman|"
          "LEGO Harry Potter: Years 1-4|LEGO Indiana Jones|LEGO Indiana Jones 2|"
          "LEGO Pirates of the Caribbean|LEGO Rock Band|LEGO Star Wars III|"
          "LEGO Star Wars: The Complete Saga|Nickelodeon Dance|Sesame Street|Hole in the Wall|"
          "A Kingdom for Keflings|A World of Keflings",
    3006: "Bellator MMA|Castle Crashers|Double Dragon Neon|Fight Night Champion|Foul Play|"
          "Marvel Avengers: Battle for Earth|PowerUp Heroes|UFC Trainer|UFC Undisputed 3|WWE 12|WWE 2K14",
    3007: "Dance Central 2|Dance Central 3|LEGO Rock Band|Nickelodeon Dance|Rhythm Party|Rock Band 3|"
          "Zumba Rush",
    3008: "Adventures of Shuggy|Banjo-Kazooie: Nuts & Bolts|Fez|Jet Set Radio|Leedmees|Sonic Adventure|"
          "Sonic Adventure 2|Sonic Generations|Sonic the Hedgehog 4: Episode II|Spelunky",
    3009: "Cars 2|El Chavo Kart|H.A.W.X.|H.A.W.X. 2|Hydro Thunder Hurricane|Kinect Joy Ride|"
          "Trials Evolution|Trials HD|Wipeout: In the Zone|Zombie Driver HD",
    3010: "Bastion|Borderlands|Dragon Age II|Dragon Age: Origins|Dungeon Defenders|Dust: An Elysian Tail|"
          "Fable Heroes|Fable III|Fable: The Journey|Faery: Legends of Avalon|Fallout 3|"
          "Fallout: New Vegas|Fusion: Genesis|Mass Effect|Mass Effect 2|"
          "The Lord of the Rings: War in the North",
    3011: "Alan Wake's American Nightmare|Battlefield 3|BioShock|BioShock 2|Borderlands|"
          "Call of Duty 2|Call of Duty 3|Call of Duty 4: Modern Warfare|Call of Duty Classic|"
          "Call of Duty: Black Ops|Call of Duty: Modern Warfare 2|Call of Duty: Modern Warfare 3|"
          "Call of Duty: World at War|Call of Juarez: Bound in Blood|Counter-Strike: Global Offensive|"
          "Crysis 2|Galaga Legions DX|Gears of War|Gears of War 2|Gears of War 3|"
          "Geometry Wars: Retro Evolved 2|Ghost Recon Advanced Warfighter|"
          "Ghost Recon Advanced Warfighter 2|GoldenEye 007: Reloaded|Gotham City Impostors|Halo 3|Halo 4|"
          "Halo: Combat Evolved|Halo: Combat Evolved Anniversary|Halo: Reach|Left 4 Dead 2|"
          "Monday Night Combat|Rainbow Six Vegas|Rainbow Six Vegas 2|"
          "Resident Evil: Operation Raccoon City|Section 8: Prejudice|Serious Sam 3: BFE|Steel Battalion|"
          "Warhammer 40,000: Kill Team|Warhammer 40,000: Space Marine|Xotic|Zeno Clash",
    3012: "A Kingdom for Keflings|A World of Keflings|Awesomenauts|Defenders of Ardania|Dungeon Defenders|"
          "Halo Wars|Happy Wars|Iron Brigade|Kinectimals|Plants vs. Zombies|R.U.S.E.|ScreamRide|"
          "Tom Clancy's EndWar|Toy Soldiers|Toy Soldiers: Cold War|Tropico 4|XCOM: Enemy Unknown",
    3013: "3 on 3 NHL Arcade|Avatar Golf|Avatar Paintball|Bellator MMA|Cabela's Adventure Camp|"
          "College Lacrosse 2012|EA SPORTS Active 2|FIFA 14|FIFA 15|FIFA Soccer 12|FIFA Soccer 13|"
          "FIFA Street|Fight Night Champion|Grand Slam Tennis 2|Kinect Sports: Season Two|MLB 2K13|"
          "Madden NFL 12|Madden NFL 13|Madden NFL 15|Madden NFL Arcade|NBA JAM: On Fire Edition|"
          "NCAA Football 12|NCAA Football 14|NFL Blitz|NHL 12|NHL 13|NHL 14|Rapala for Kinect|SSX|"
          "The Biggest Loser: Ultimate Workout|Tiger Woods PGA TOUR 13|Tony Hawk's Pro Skater HD|"
          "UFC Trainer|UFC Undisputed 3|WWE 12|WWE 2K14|Your Shape: Fitness Evolved 2012|Zumba Rush",
    3018: "Full House Poker|Magic 2013|UNO|World Series of Poker: Full House Pro",
    3019: "Bejeweled 2|Call of Duty Classic|Galaga Legions DX|Jet Set Radio|Sonic Adventure|"
          "Sonic Adventure 2",
    3022: "Bejeweled 2|Dead Space Ignition|Fez|Happy Tree Friends: False Alarm|Leedmees|Peggle|"
          "Plants vs. Zombies|Portal 2|Portal: Still Alive|Warp|Wreckateer|Zuma's Revenge!",
    3028: "Avatar Kinect|Dance Central 2|Dance Central 3|Double Fine Happy Action Theater|"
          "EA SPORTS Active 2|Fable: The Journey|Fantastic Pets|Fruit Ninja Kinect|Haunt|Hole in the Wall|"
          "Kinect Adventures!|Kinect Fun Labs|Kinect Joy Ride|Kinect Rush|Kinect Sports: Season Two|"
          "Kinect Star Wars|Kinect: Disneyland Adventures|Kinectimals|Leedmees|"
          "Marvel Avengers: Battle for Earth|Nickelodeon Dance|PowerUp Heroes|Rapala for Kinect|"
          "Rhythm Party|Sesame Street|Steel Battalion|The Biggest Loser: Ultimate Workout|UFC Trainer|"
          "Wreckateer|Your Shape: Fitness Evolved 2012|Zumba Rush",
    3029: "Avatar Adventurers|Avatar Golf|Avatar Kinect|Avatar Legends|Avatar Paintball|Full House Poker",
}.items()}

PUBLISHERS = {"EA": "Electronic Arts", "US": "Ubisoft", "AV": "Activision", "MS": "Microsoft Studios",
              "CC": "Capcom", "WR": "Warner Bros. Interactive", "TT": "Take-Two Interactive", "TQ": "THQ",
              "LA": "LucasArts", "BV": "Disney Interactive", "BS": "Bethesda Softworks", "SE": "SEGA",
              "MJ": "Majesco", "KY": "Kalypso Media"}


def of(name: str) -> dict[int, str]:
    """The genres of a game: their numbers and names."""
    return {number: NAMES[number] for number, games in GAMES.items() if name in games}


def publisher(title_id: int) -> str:
    return PUBLISHERS.get((title_id >> 16).to_bytes(2, "big").decode("latin-1"), "")
