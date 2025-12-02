import { Elysia, t } from "elysia";
import { swagger } from "@elysiajs/swagger";
import { cors } from "@elysiajs/cors";
import { jwt } from "@elysiajs/jwt";
import { prisma } from "./lib/prisma";

const app = new Elysia()
    .use(cors())
    .use(swagger())
    .use(
        jwt({
            name: "jwt",
            secret: process.env.JWT_SECRET || "supersecret",
        })
    )
    .onError(({ code, error, set }) => {
        if (code === "NOT_FOUND") {
            set.status = 404;
            return { status: "error", message: "Not Found" };
        }
        console.error(error);
        set.status = 500;
        return { status: "error", message: "Internal Server Error" };
    })

    // Auth Group
    .group("/auth", (app) =>
        app
            .post(
                "/register",
                async ({ body, set }) => {
                    const { username, email, password } = body;

                    // Validasi email
                    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
                    if (!emailRegex.test(email)) {
                        set.status = 400;
                        return { status: "error", message: "Invalid email format" };
                    }

                    // Check if user exists
                    const existingUser = await prisma.user.findFirst({
                        where: {
                            OR: [{ username }, { email }],
                        },
                    });

                    if (existingUser) {
                        set.status = 400;
                        return { status: "error", message: "Username or Email already exists" };
                    }

                    // Hash password
                    const hashedPassword = await Bun.password.hash(password);

                    // Create user
                    const user = await prisma.user.create({
                        data: {
                            username,
                            email,
                            password: hashedPassword,
                        },
                    });

                    return {
                        status: "success",
                        message: "User registered successfully",
                        data: { id: user.id, username: user.username, email: user.email },
                    };
                },
                {
                    body: t.Object({
                        username: t.String(),
                        email: t.String(),
                        password: t.String({ minLength: 6 }),
                    }),
                }
            )
            .post(
                "/login",
                async ({ body, jwt, set }) => {
                    const { username, password } = body;

                    const user = await prisma.user.findUnique({
                        where: { username },
                    });

                    if (!user) {
                        set.status = 400;
                        return { status: "error", message: "Invalid credentials" };
                    }

                    const isMatch = await Bun.password.verify(password, user.password);
                    if (!isMatch) {
                        set.status = 400;
                        return { status: "error", message: "Invalid credentials" };
                    }

                    const token = await jwt.sign({
                        id: user.id,
                        username: user.username,
                    });

                    return {
                        status: "success",
                        message: "Login successful",
                        token,
                        user: { id: user.id, username: user.username, email: user.email },
                    };
                },
                {
                    body: t.Object({
                        username: t.String(),
                        password: t.String(),
                    }),
                }
            )
    )

    // Protected Routes
    .guard(
        {
            beforeHandle: async ({ jwt, headers, set }) => {
                const authHeader = headers["authorization"];
                if (!authHeader) {
                    set.status = 401;
                    return { status: "error", message: "Unauthorized" };
                }

                const token = authHeader.split(" ")[1];
                if (!token) {
                    set.status = 401;
                    return { status: "error", message: "Unauthorized" };
                }

                const profile = await jwt.verify(token);
                if (!profile) {
                    set.status = 401;
                    return { status: "error", message: "Unauthorized" };
                }
            },
        },
        (app) =>
            app
                .derive(async ({ jwt, headers }) => {
                    const authHeader = headers["authorization"];
                    const token = authHeader!.split(" ")[1];
                    const profile = await jwt.verify(token);

                    return {
                        user: profile as { id: number; username: string }
                    };
                })
                // Favorites Music
                .post(
                    "/favorites/music",
                    async ({ body, user }) => {
                        const { musicId } = body;

                        // Check if already favorited
                        const existing = await prisma.favoriteMusic.findFirst({
                            where: { userId: user.id, musicId },
                        });

                        if (existing) {
                            return { status: "success", message: "Already in favorites" };
                        }

                        await prisma.favoriteMusic.create({
                            data: { userId: user.id, musicId },
                        });

                        return { status: "success", message: "Added to favorites" };
                    },
                    {
                        body: t.Object({
                            musicId: t.Number(),
                        }),
                    }
                )
                .delete("/favorites/music/:id", async ({ params: { id }, user }) => {
                    const musicId = parseInt(id);

                    await prisma.favoriteMusic.deleteMany({
                        where: { userId: user.id, musicId },
                    });

                    return { status: "success", message: "Removed from favorites" };
                })
                .get("/favorites/music", async ({ user }) => {
                    const favorites = await prisma.favoriteMusic.findMany({
                        where: { userId: user.id },
                        orderBy: { createdAt: "desc" },
                    });

                    return { status: "success", data: favorites };
                })

                // Favorites Video
                .post(
                    "/favorites/video",
                    async ({ body, user }) => {
                        const { videoId } = body;

                        const existing = await prisma.favoriteVideo.findFirst({
                            where: { userId: user.id, videoId },
                        });

                        if (existing) {
                            return { status: "success", message: "Already in favorites" };
                        }

                        await prisma.favoriteVideo.create({
                            data: { userId: user.id, videoId },
                        });

                        return { status: "success", message: "Added to favorites" };
                    },
                    {
                        body: t.Object({
                            videoId: t.Number(),
                        }),
                    }
                )
                .delete("/favorites/video/:id", async ({ params: { id }, user }) => {
                    const videoId = parseInt(id);

                    await prisma.favoriteVideo.deleteMany({
                        where: { userId: user.id, videoId },
                    });

                    return { status: "success", message: "Removed from favorites" };
                })
                .get("/favorites/video", async ({ user }) => {
                    const favorites = await prisma.favoriteVideo.findMany({
                        where: { userId: user.id },
                        orderBy: { createdAt: "desc" },
                    });

                    return { status: "success", data: favorites };
                })

                // History
                .post(
                    "/history",
                    async ({ body, user }) => {
                        const { musicId, videoId } = body;

                        await prisma.history.create({
                            data: { userId: user.id, musicId, videoId },
                        });

                        return { status: "success", message: "History recorded" };
                    },
                    {
                        body: t.Object({
                            musicId: t.Optional(t.Number()),
                            videoId: t.Optional(t.Number()),
                        }),
                    }
                )
                .get("/history", async ({ user }) => {
                    const history = await prisma.history.findMany({
                        where: { userId: user.id },
                        orderBy: { playedAt: "desc" },
                        take: 50,
                    });

                    return { status: "success", data: history };
                })
    )

    .listen(3870);

console.log(`Server User Backend berjalan di ${app.server?.url}`);