import express, { Application, Request, Response, NextFunction } from 'express';
import dotenv from 'dotenv';
import cors from 'cors';
import { MongoClient, ServerApiVersion, ObjectId, Collection } from 'mongodb';
import { createRemoteJWKSet, jwtVerify } from 'jose-cjs';

dotenv.config();

const app: Application = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

const uri = process.env.MONGO_URI as string;

const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  }
});

// Event type
type EventStatus = 'DRAFT' | 'PUBLISHED' | 'CLOSED';

interface EventDocument {
  title: string;
  description: string;
  date: Date;
  location: string;
  category: string;
  maxVolunteers: number;
  registeredCount: number;
  requiredSkills: string[];
  registrationDeadline: Date;
  organizerId: string;
  status: EventStatus;
  createdAt: Date;
  updatedAt: Date;
}

let eventsCollection: Collection<EventDocument>;


// Volunteer Registration type
type RegistrationStatus =
  | "PENDING"
  | "CONFIRMED"
  | "COMPLETED"
  | "CANCELLED"
  | "REJECTED";

interface RegistrationDocument {
  eventId: string;
  volunteerId: string;
  status: RegistrationStatus;
  registeredAt: Date;
  updatedAt: Date;
}

let registrationsCollection: Collection<RegistrationDocument>;


// Volunteer Application type
type VolunteerApplicationStatus =
  | "PENDING"
  | "APPROVED"
  | "REJECTED";

interface VolunteerApplicationDocument {
  userId: string;
  name: string;
  email: string;
  phone: string;
  motivation: string;
  skills: string[];
  availability: string;
  status: VolunteerApplicationStatus;
  submittedAt: Date;
  updatedAt: Date;
  reviewedAt?: Date;
  reviewedBy?: string;
}

let volunteerApplicationsCollection:
  Collection<VolunteerApplicationDocument>;

let usersCollection: Collection;

let sessionsCollection: Collection;



// Organizer Profile type
interface OrganizerProfile {
  organizerId: string;
  organizationName: string;
  phone: string;
  location: string;
  bio: string;
  website: string;
  createdAt: Date;
  updatedAt: Date;
}

let organizerProfilesCollection: Collection<OrganizerProfile>;

// Setup JWKS for token verification
const JWKS = createRemoteJWKSet(
  new URL(`${process.env.CLIENT_URL || 'http://localhost:3000'}/api/auth/jwks`)
);

// Token Verification Middleware
const verifyToken = async (req: Request, res: Response, next: NextFunction): Promise<any> => {
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    return res.status(401).json({ message: 'Unauthorized' });
  }
  const token = authHeader.split(' ')[1];
  if (!token) {
    return res.status(401).json({ message: 'Unauthorized' });
  }

  try {
    const { payload } = await jwtVerify(token, JWKS);
    (req as any).user = payload;
    next();
  } catch (error) {
    return res.status(403).json({ message: 'Forbidden' });
  }
};

// Organizer Authorization
const requireOrganizer = (
  req: Request,
  res: Response,
  next: NextFunction
): void => {
  if ((req as any).user?.role !== "ORGANIZER") {
    res.status(403).json({
      message: "Only organizers can perform this action.",
    });
    return;
  }
  next();
};

// Volunteer Authorization
const requireVolunteer = (
  req: Request,
  res: Response,
  next: NextFunction
): void => {
  if ((req as any).user?.role !== "VOLUNTEER") {
    res.status(403).json({
      message: "Only volunteers can perform this action.",
    });
    return;
  }
  next();
};


// User Authorization
const requireUser = (
  req: Request,
  res: Response,
  next: NextFunction
): void => {
  if ((req as any).user?.role !== "USER") {
    res.status(403).json({
      success: false,
      message: "Only regular users can apply to become volunteers.",
    });
    return;
  }

  next();
};


// Event Validation Helpers
const categories = [
  "Environment",
  "Education",
  "Healthcare",
  "Community",
  "Animal Welfare",
  "Other",
];

const filterCategories = ['All', ...categories];

const isValidDate = (value: unknown): value is string => {
  return typeof value === "string" && !Number.isNaN(Date.parse(value));
};

const escapeRegex = (value: string): string => {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
};

// ===============================
// ROUTES
// ===============================


// GET Organizer Profile
app.get(
  "/api/organizer/profile",
  verifyToken,
  requireOrganizer,
  async (req: Request, res: Response) => {
    try {
      const organizerId = (req as any).user.id;

      const profile = await organizerProfilesCollection.findOne({
        organizerId,
      });

      res.status(200).json({
        success: true,
        profile,
      });
    } catch (error) {
      console.error("Get organizer profile error:", error);

      res.status(500).json({
        message: "Failed to fetch organizer profile.",
      });
    }
  }
);

// CREATE OR UPDATE Organizer Profile
app.put(
  "/api/organizer/profile",
  verifyToken,
  requireOrganizer,
  async (req: Request, res: Response) => {
    try {
      const organizerId = (req as any).user.id;

      const {
        organizationName,
        phone,
        location,
        bio,
        website,
      } = req.body;

      if (
        typeof organizationName !== "string" ||
        !organizationName.trim()
      ) {
        res.status(400).json({
          message: "Organization name is required.",
        });
        return;
      }

      const profileData = {
        organizationName: organizationName.trim(),
        phone: typeof phone === "string" ? phone.trim() : "",
        location: typeof location === "string" ? location.trim() : "",
        bio: typeof bio === "string" ? bio.trim() : "",
        website: typeof website === "string" ? website.trim() : "",
        updatedAt: new Date(),
      };

      await organizerProfilesCollection.updateOne(
        { organizerId },
        {
          $set: profileData,
          $setOnInsert: {
            organizerId,
            createdAt: new Date(),
          },
        },
        { upsert: true }
      );

      const profile = await organizerProfilesCollection.findOne({
        organizerId,
      });

      res.status(200).json({
        success: true,
        message: "Profile saved successfully.",
        profile,
      });
    } catch (error) {
      console.error("Update organizer profile error:", error);

      res.status(500).json({
        message: "Failed to save organizer profile.",
      });
    }
  }
);


// GET All Published Events with Pagination
app.get("/api/events", async (req: Request, res: Response) => {
  try {
    const { category, search } = req.query;

    // Validate category
    if (
      typeof category === "string" &&
      !filterCategories.includes(category)
    ) {
      res.status(400).json({
        success: false,
        message: "Invalid event category.",
      });
      return;
    }

    // Pagination
    const page = Math.max(1, Number(req.query.page) || 1);
    const limit = Math.min(
      50,
      Math.max(1, Number(req.query.limit) || 6)
    );
    const skip = (page - 1) * limit;

    // Build filter
    const filter: Record<string, unknown> = {
      status: "PUBLISHED",
    };

    if (typeof category === "string" && category !== "All") {
      filter.category = category;
    }

    if (typeof search === "string" && search.trim()) {
      const searchRegex = new RegExp(
        escapeRegex(search.trim()),
        "i"
      );

      filter.$or = [
        { title: searchRegex },
        { description: searchRegex },
        { location: searchRegex },
      ];
    }

    // Fetch events and total count
    const [events, totalEvents] = await Promise.all([
      eventsCollection
        .find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit)
        .toArray(),

      eventsCollection.countDocuments(filter),
    ]);

    const totalPages = Math.ceil(totalEvents / limit);

    res.status(200).json({
      success: true,
      events,
      pagination: {
        currentPage: page,
        totalPages,
        totalEvents,
        limit,
        hasNextPage: page < totalPages,
        hasPrevPage: page > 1,
      },
    });
  } catch (error) {
    console.error("Get events error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to fetch events.",
    });
  }
});

// GET Upcoming Published Events with Statistics
app.get("/api/events/upcoming", async (req: Request, res: Response) => {
  try {
    const now = new Date();

    const filter = {
      status: "PUBLISHED",
      date: { $gte: now },
    };

    const [events, statistics] = await Promise.all([
      eventsCollection
        .aggregate([
          { $match: filter },
          { $sort: { date: 1 } },
          { $limit: 6 },
          {
            $addFields: {
              registeredCount: {
                $ifNull: ["$registeredCount", 0],
              },
              availableSlots: {
                $max: [
                  0,
                  {
                    $subtract: [
                      "$maxVolunteers",
                      { $ifNull: ["$registeredCount", 0] },
                    ],
                  },
                ],
              },
            },
          },
        ])
        .toArray(),

      eventsCollection.aggregate([
        { $match: filter },
        {
          $facet: {
            totalEvents: [
              { $count: "count" },
            ],
            categories: [
              {
                $group: {
                  _id: "$category",
                  count: { $sum: 1 },
                },
              },
              {
                $project: {
                  _id: 0,
                  name: "$_id",
                  count: 1,
                },
              },
              { $sort: { name: 1 } },
            ],
            thisMonth: [
              {
                $match: {
                  $expr: {
                    $and: [
                      {
                        $eq: [
                          {
                            $month: {
                              date: "$date",
                              timezone: "Asia/Dhaka",
                            },
                          },
                          now.getMonth() + 1,
                        ],
                      },
                      {
                        $eq: [
                          {
                            $year: {
                              date: "$date",
                              timezone: "Asia/Dhaka",
                            },
                          },
                          now.getFullYear(),
                        ],
                      },
                    ],
                  },
                },
              },
              { $count: "count" },
            ],
          },
        },
      ]).toArray(),
    ]);

    const stats = statistics[0];

    res.status(200).json({
      success: true,
      events,
      stats: {
        totalEvents: stats.totalEvents[0]?.count ?? 0,
        activeCategories: stats.categories.length,
        thisMonthEvents: stats.thisMonth[0]?.count ?? 0,
        categories: stats.categories,
      },
    });
  } catch (error) {
    console.error("Get upcoming events error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to fetch upcoming events.",
    });
  }
});


// GET Homepage Hero Events (Top 3)
// GET Homepage Hero Data
app.get("/api/home/hero", async (req: Request, res: Response) => {
  try {
    const now = new Date();

    // Get all published events
    const publishedEvents = await eventsCollection
      .find({ status: "PUBLISHED" })
      .toArray();

    // Select upcoming events
    const upcomingEvents = publishedEvents
      .filter((event) => {
        const eventDate = new Date(event.date);
        return (
          !Number.isNaN(eventDate.getTime()) &&
          eventDate > now
        );
      })
      .sort(
        (a, b) =>
          new Date(a.date).getTime() -
          new Date(b.date).getTime()
      )
      .slice(0, 3);

    // Get event IDs as strings because registration.eventId is a string
    const eventIds = upcomingEvents.map((event) =>
      event._id.toString()
    );

    // Count registrations for the selected events
    const registrationCounts =
      eventIds.length > 0
        ? await registrationsCollection
          .aggregate([
            {
              $match: {
                eventId: { $in: eventIds },
                status: {
                  $in: ["PENDING", "CONFIRMED", "COMPLETED"],
                },
              },
            },
            {
              $group: {
                _id: "$eventId",
                registered: { $sum: 1 },
              },
            },
          ])
          .toArray()
        : [];

    // Convert registration counts into a lookup object
    const registrationCountMap = new Map(
      registrationCounts.map((item) => [
        item._id,
        item.registered,
      ])
    );

    // Format events for the Hero Section
    const events = upcomingEvents.map((event) => ({
      id: event._id.toString(),
      title: event.title,
      date: event.date,
      location: event.location,
      category: event.category,
      capacity: event.maxVolunteers,
      registered:
        registrationCountMap.get(event._id.toString()) ?? 0,
    }));

    // Homepage statistics
    const [totalEvents, activeVolunteers, completedParticipations] = await Promise.all([
      eventsCollection.countDocuments({
        status: { $in: ["PUBLISHED", "CLOSED"] },
      }),
      registrationsCollection.aggregate([
        {
          $match: {
            status: { $in: ["CONFIRMED", "COMPLETED"] },
          },
        },
        {
          $group: {
            _id: "$volunteerId",
          },
        },
        {
          $count: "total",
        },
      ]).toArray(),
      registrationsCollection.countDocuments({
        status: "COMPLETED",
      }),
    ]);

    res.status(200).json({
      success: true,
      events,
      stats: {
        events: totalEvents,
        volunteers: activeVolunteers.length,
        completedParticipations,
      },
    });
  } catch (error) {
    console.error("Homepage hero data error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to fetch homepage hero data.",
    });
  }
});

// GET Organizer's Events
app.get(
  "/api/events/my-events",
  verifyToken,
  requireOrganizer,
  async (req: Request, res: Response) => {
    try {
      const user = (req as any).user;

      const events = await eventsCollection
        .find({ organizerId: user.id })
        .sort({ createdAt: -1 })
        .toArray();

      res.status(200).json({
        success: true,
        events,
      });
    } catch (error) {
      res.status(500).json({
        message: "Failed to fetch your events.",
      });
    }
  }
);

// GET Single Event
app.get("/api/events/:id", verifyToken, async (req: Request, res: Response) => {
  try {
    const { id } = req.params;

    if (typeof id !== 'string' || !ObjectId.isValid(id)) {
      res.status(400).json({ message: "Invalid event ID." });
      return;
    }

    const event = await eventsCollection.findOne({
      _id: new ObjectId(id),
      status: "PUBLISHED",
    });

    if (!event) {
      res.status(404).json({ message: "Event not found." });
      return;
    }

    res.status(200).json({
      success: true,
      event,
    });
  } catch (error) {
    res.status(500).json({
      message: "Failed to fetch event.",
    });
  }
});

// CREATE Event
app.post(
  "/api/events",
  verifyToken,
  requireOrganizer,
  async (req: Request, res: Response) => {
    try {
      const {
        title,
        description,
        date,
        location,
        category,
        maxVolunteers,
        requiredSkills,
        registrationDeadline,
        status = "PUBLISHED",
      } = req.body;

      if (
        !title?.trim() ||
        !description?.trim() ||
        !location?.trim() ||
        !category ||
        !isValidDate(date) ||
        !isValidDate(registrationDeadline) ||
        !Array.isArray(requiredSkills)
      ) {
        res.status(400).json({
          message: "Please provide all required event information.",
        });
        return;
      }

      if (!categories.includes(category)) {
        res.status(400).json({ message: "Invalid event category." });
        return;
      }

      if (
        !Number.isInteger(Number(maxVolunteers)) ||
        Number(maxVolunteers) < 1
      ) {
        res.status(400).json({
          message: "Maximum volunteers must be at least 1.",
        });
        return;
      }

      if (!["DRAFT", "PUBLISHED"].includes(status)) {
        res.status(400).json({ message: "Invalid event status." });
        return;
      }

      const eventDate = new Date(date);
      const deadlineDate = new Date(registrationDeadline);

      if (deadlineDate >= eventDate) {
        res.status(400).json({
          message: "Registration deadline must be before the event date.",
        });
        return;
      }

      const user = (req as any).user;

      const newEvent: EventDocument = {
        title: title.trim(),
        description: description.trim(),
        date: eventDate,
        location: location.trim(),
        category,
        maxVolunteers: Number(maxVolunteers),
        registeredCount: 0,
        requiredSkills: requiredSkills
          .filter((skill: unknown) => typeof skill === "string")
          .map((skill: string) => skill.trim())
          .filter(Boolean),
        registrationDeadline: deadlineDate,
        organizerId: user.id,
        status,
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const result = await eventsCollection.insertOne(newEvent);

      res.status(201).json({
        success: true,
        message: "Event created successfully.",
        event: {
          ...newEvent,
          _id: result.insertedId,
        },
      });
    } catch (error) {
      res.status(500).json({
        message: "Failed to create event.",
      });
    }
  }
);

// UPDATE Event
app.patch(
  "/api/events/:id",
  verifyToken,
  requireOrganizer,
  async (req: Request, res: Response) => {
    try {
      const { id } = req.params;

      if (typeof id !== 'string' || !ObjectId.isValid(id)) {
        res.status(400).json({ message: "Invalid event ID." });
        return;
      }

      const user = (req as any).user;

      const event = await eventsCollection.findOne({
        _id: new ObjectId(id),
      });

      if (!event) {
        res.status(404).json({ message: "Event not found." });
        return;
      }

      if (event.organizerId !== user.id) {
        res.status(403).json({
          message: "You can only update your own events.",
        });
        return;
      }

      const allowedFields = [
        "title",
        "description",
        "date",
        "location",
        "category",
        "maxVolunteers",
        "requiredSkills",
        "registrationDeadline",
        "status",
      ];

      const updates: Record<string, unknown> = {};

      for (const field of allowedFields) {
        if (req.body[field] !== undefined) {
          updates[field] = req.body[field];
        }
      }

      if (Object.keys(updates).length === 0) {
        res.status(400).json({ message: "No valid fields provided." });
        return;
      }

      if (
        updates.title !== undefined &&
        (typeof updates.title !== "string" || !updates.title.trim())
      ) {
        res.status(400).json({ message: "Invalid event title." });
        return;
      }

      if (
        updates.description !== undefined &&
        (typeof updates.description !== "string" ||
          !updates.description.trim())
      ) {
        res.status(400).json({ message: "Invalid description." });
        return;
      }

      if (
        updates.category !== undefined &&
        (typeof updates.category !== "string" ||
          !categories.includes(updates.category))
      ) {
        res.status(400).json({ message: "Invalid event category." });
        return;
      }

      if (
        updates.date !== undefined &&
        !isValidDate(updates.date)
      ) {
        res.status(400).json({ message: "Invalid event date." });
        return;
      }

      if (
        updates.registrationDeadline !== undefined &&
        !isValidDate(updates.registrationDeadline)
      ) {
        res.status(400).json({ message: "Invalid registration deadline." });
        return;
      }

      if (
        updates.maxVolunteers !== undefined &&
        (!Number.isInteger(Number(updates.maxVolunteers)) ||
          Number(updates.maxVolunteers) < 1)
      ) {
        res.status(400).json({ message: "Invalid volunteer capacity." });
        return;
      }

      if (
        updates.maxVolunteers !== undefined &&
        Number(updates.maxVolunteers) < (event.registeredCount ?? 0)
      ) {
        return res.status(400).json({
          success: false,
          message: `Maximum volunteers cannot be less than the current registered count (${event.registeredCount ?? 0}).`,
        });
      }

      if (
        updates.requiredSkills !== undefined &&
        !Array.isArray(updates.requiredSkills)
      ) {
        res.status(400).json({ message: "Invalid required skills." });
        return;
      }

      if (
        updates.status !== undefined &&
        !["DRAFT", "PUBLISHED", "CLOSED"].includes(
          updates.status as string
        )
      ) {
        res.status(400).json({ message: "Invalid event status." });
        return;
      }

      if (typeof updates.title === "string") {
        updates.title = updates.title.trim();
      }

      if (typeof updates.description === "string") {
        updates.description = updates.description.trim();
      }

      if (typeof updates.location === "string") {
        if (!updates.location.trim()) {
          res.status(400).json({ message: "Invalid event location." });
          return;
        }
        updates.location = updates.location.trim();
      }

      if (updates.date !== undefined) {
        updates.date = new Date(updates.date as string);
      }

      if (updates.registrationDeadline !== undefined) {
        updates.registrationDeadline = new Date(
          updates.registrationDeadline as string
        );
      }

      if (updates.maxVolunteers !== undefined) {
        updates.maxVolunteers = Number(updates.maxVolunteers);
      }

      if (Array.isArray(updates.requiredSkills)) {
        updates.requiredSkills = updates.requiredSkills
          .filter((skill): skill is string => typeof skill === "string")
          .map((skill) => skill.trim())
          .filter(Boolean);
      }

      const resultingDate = (updates.date ?? event.date) as Date;
      const resultingDeadline = (
        updates.registrationDeadline ?? event.registrationDeadline
      ) as Date;

      if (resultingDeadline >= resultingDate) {
        res.status(400).json({
          message: "Registration deadline must be before the event date.",
        });
        return;
      }

      updates.updatedAt = new Date();

      const updatedEvent = await eventsCollection.findOneAndUpdate(
        { _id: new ObjectId(id) },
        { $set: updates },
        { returnDocument: "after" }
      );

      res.status(200).json({
        success: true,
        message: "Event updated successfully.",
        event: updatedEvent,
      });
    } catch (error) {
      res.status(500).json({
        message: "Failed to update event.",
      });
    }
  }
);

// DELETE Event
app.delete(
  "/api/events/:id",
  verifyToken,
  requireOrganizer,
  async (req: Request, res: Response) => {
    try {
      const { id } = req.params;

      if (typeof id !== 'string' || !ObjectId.isValid(id)) {
        res.status(400).json({ message: "Invalid event ID." });
        return;
      }

      const user = (req as any).user;

      const result = await eventsCollection.deleteOne({
        _id: new ObjectId(id),
        organizerId: user.id,
      });

      if (result.deletedCount === 0) {
        res.status(404).json({
          message: "Event not found or you are not the owner.",
        });
        return;
      }

      res.status(200).json({
        success: true,
        message: "Event deleted successfully.",
      });
    } catch (error) {
      res.status(500).json({
        message: "Failed to delete event.",
      });
    }
  }
);


// Volunteer Registration for an Event API

// POST /api/registrations
app.post(
  "/api/registrations",
  verifyToken,
  requireVolunteer,
  async (req: Request, res: Response) => {

    let capacityReserved = false;
    let reservedEventId: ObjectId | null = null;
    try {
      const { eventId } = req.body;
      const volunteerId = (req as any).user.id;

      if (
        typeof eventId !== "string" ||
        !ObjectId.isValid(eventId)
      ) {
        res.status(400).json({
          message: "Invalid event ID.",
        });
        return;
      }

      const event = await eventsCollection.findOne({
        _id: new ObjectId(eventId),
        status: "PUBLISHED",
      });

      if (!event) {
        res.status(404).json({
          message: "Published event not found.",
        });
        return;
      }

      const now = new Date();

      if (new Date(event.registrationDeadline) <= now) {
        res.status(400).json({
          message: "Registration deadline has passed.",
        });
        return;
      }

      if (new Date(event.date) <= now) {
        res.status(400).json({
          message: "This event has already started or ended.",
        });
        return;
      }

      const existingRegistration =
        await registrationsCollection.findOne({
          eventId,
          volunteerId,
        });

      if (existingRegistration) {
        res.status(409).json({
          message: "You have already registered for this event.",
        });
        return;
      }

      // Atomically reserve one slot
      const capacityResult = await eventsCollection.updateOne(
        {
          _id: new ObjectId(eventId),
          status: "PUBLISHED",
          registrationDeadline: { $gt: now },
          date: { $gt: now },
          $expr: {
            $lt: [
              { $ifNull: ["$registeredCount", 0] },
              "$maxVolunteers",
            ],
          },
        },
        {
          $inc: { registeredCount: 1 },
          $set: { updatedAt: now },
        }
      );

      if (capacityResult.modifiedCount === 0) {
        res.status(400).json({
          message: "Sorry, this event is already full or registration is closed.",
        });
        return;
      }
      capacityReserved = true;
      reservedEventId = new ObjectId(eventId);

      const registration: RegistrationDocument = {
        eventId,
        volunteerId,
        status: "PENDING",
        registeredAt: new Date(),
        updatedAt: new Date(),
      };

      const result =
        await registrationsCollection.insertOne(registration);
      capacityReserved = false;

      res.status(201).json({
        success: true,
        message: "Successfully registered for the event!",
        registration: {
          ...registration,
          _id: result.insertedId,
        },
      });
    } catch (error: any) {

      // Rollback reserved capacity if registration insertion fails
      if (capacityReserved && reservedEventId) {
        try {
          await eventsCollection.updateOne(
            {
              _id: reservedEventId,
              registeredCount: { $gt: 0 },
            },
            {
              $inc: { registeredCount: -1 },
              $set: { updatedAt: new Date() },
            }
          );
        } catch (rollbackError) {
          console.error("Capacity rollback error:", rollbackError);
        }
      }

      if (error?.code === 11000) {
        res.status(409).json({
          message: "You have already registered for this event.",
        });
        return;
      }

      console.error("Registration error:", error);

      res.status(500).json({
        message: "Failed to register for this event.",
      });
    }
  }
);

// Get/ api/registrations
app.get(
  "/api/registrations/my-registrations",
  verifyToken,
  requireVolunteer,
  async (req: Request, res: Response) => {
    try {
      const volunteerId = (req as any).user.id;

      const registrations = await registrationsCollection
        .find({ volunteerId })
        .sort({ registeredAt: -1 })
        .toArray();

      const registrationsWithEvents = await Promise.all(
        registrations.map(async (registration) => {
          const event = await eventsCollection.findOne({
            _id: new ObjectId(registration.eventId),
          });

          return {
            ...registration,
            event,
          };
        })
      );

      res.status(200).json({
        success: true,
        registrations: registrationsWithEvents,
      });
    } catch (error) {
      console.error("Fetch registrations error:", error);

      res.status(500).json({
        message: "Failed to fetch your registrations.",
      });
    }
  }
);

// PATCH /api/registrations/:id/status
app.patch(
  "/api/registrations/:id/cancel",
  verifyToken,
  requireVolunteer,
  async (req: Request, res: Response) => {
    try {
      const { id } = req.params;
      const volunteerId = (req as any).user.id;

      if (typeof id !== "string" || !ObjectId.isValid(id)) {
        res.status(400).json({
          message: "Invalid registration ID.",
        });
        return;
      }

      const registration = await registrationsCollection.findOne({
        _id: new ObjectId(id),
        volunteerId,
      });

      if (!registration) {
        res.status(404).json({
          message: "Registration not found.",
        });
        return;
      }

      if (!["PENDING", "CONFIRMED"].includes(registration.status)) {
        res.status(400).json({
          message: "This registration cannot be cancelled.",
        });
        return;
      }

      const event = await eventsCollection.findOne({
        _id: new ObjectId(registration.eventId),
      });

      if (!event || new Date(event.date) <= new Date()) {
        res.status(400).json({
          message: "You cannot cancel after the event has started.",
        });
        return;
      }

      const result = await registrationsCollection.updateOne(
        {
          _id: new ObjectId(id),
          volunteerId,
          status: { $in: ["PENDING", "CONFIRMED"] },
        },
        {
          $set: {
            status: "CANCELLED",
            updatedAt: new Date(),
          },
        }
      );

      if (result.modifiedCount === 0) {
        return res.status(409).json({
          success: false,
          message: "Registration status has already changed.",
        });
      }

      // Decrease registered count after successful cancellation
      await eventsCollection.updateOne(
        {
          _id: new ObjectId(registration.eventId),
          registeredCount: { $gt: 0 },
        },
        {
          $inc: { registeredCount: -1 },
          $set: { updatedAt: new Date() },
        }
      );

      res.status(200).json({
        success: true,
        message: "Registration cancelled successfully.",
      });
    } catch (error) {
      console.error("Cancel registration error:", error);

      res.status(500).json({
        success: false,
        message: "Failed to cancel registration.",
      });
    }
  }
);

// GET /api/registrations/stats
app.get(
  "/api/registrations/stats",
  verifyToken,
  requireVolunteer,
  async (req: Request, res: Response) => {
    try {
      const volunteerId = (req as any).user.id;

      const [
        total,
        confirmed,
        pending,
        completed,
      ] = await Promise.all([
        registrationsCollection.countDocuments({
          volunteerId,
          status: { $ne: "CANCELLED" },
        }),
        registrationsCollection.countDocuments({
          volunteerId,
          status: "CONFIRMED",
        }),
        registrationsCollection.countDocuments({
          volunteerId,
          status: "PENDING",
        }),
        registrationsCollection.countDocuments({
          volunteerId,
          status: "COMPLETED",
        }),
      ]);

      res.status(200).json({
        success: true,
        stats: {
          total,
          confirmed,
          pending,
          completed,
        },
      });
    } catch (error) {
      console.error("Registration stats error:", error);

      res.status(500).json({
        message: "Failed to fetch registration statistics.",
      });
    }
  }
);

// Manage registrations for organizer's events

// GET /api/organizer/volunteers

app.get(
  "/api/organizer/volunteers",
  verifyToken,
  requireOrganizer,
  async (req: Request, res: Response) => {
    try {
      const user = (req as any).user;

      // Find only this organizer's events
      const organizerEvents = await eventsCollection
        .find({ organizerId: user.id })
        .toArray();

      if (organizerEvents.length === 0) {
        return res.status(200).json({
          success: true,
          registrations: [],
        });
      }

      const eventMap = new Map(
        organizerEvents.map((event) => [
          event._id.toString(),
          event,
        ])
      );

      const eventIds = organizerEvents.map((event) =>
        event._id.toString()
      );

      // Find registrations for those events
      const registrations = await registrationsCollection
        .find({ eventId: { $in: eventIds } })
        .sort({ registeredAt: -1 })
        .toArray();

      const result = registrations.map((registration) => ({
        ...registration,
        event: eventMap.get(registration.eventId) ?? null,
      }));

      return res.status(200).json({
        success: true,
        registrations: result,
      });
    } catch (error) {
      console.error("Organizer volunteers error:", error);

      return res.status(500).json({
        success: false,
        message: "Failed to fetch volunteer registrations.",
      });
    }
  }
);

// PATCH /api/organizer/volunteers/:id/status

app.patch(
  "/api/organizer/volunteers/:id/status",
  verifyToken,
  requireOrganizer,
  async (req: Request, res: Response) => {
    try {
      const { id } = req.params;
      const { status } = req.body;
      const user = (req as any).user;

      if (typeof id !== "string" || !ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid registration ID.",
        });
      }

      if (typeof status !== "string" || !["CONFIRMED", "REJECTED"].includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid registration status.",
        });
      }

      const registration = await registrationsCollection.findOne({
        _id: new ObjectId(id),
        status: "PENDING",
      });

      if (!registration) {
        return res.status(404).json({
          success: false,
          message: "Pending registration not found.",
        });
      }

      // Verify that this event belongs to the current organizer
      if (!ObjectId.isValid(registration.eventId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid event ID.",
        });
      }

      const event = await eventsCollection.findOne({
        _id: new ObjectId(registration.eventId),
        organizerId: user.id,
      });

      if (!event) {
        return res.status(403).json({
          success: false,
          message: "You cannot manage this registration.",
        });
      }

      const result = await registrationsCollection.updateOne(
        {
          _id: new ObjectId(id),
          status: "PENDING",
        },
        {
          $set: {
            status,
            updatedAt: new Date(),
          },
        }
      );

      if (result.modifiedCount === 0) {
        return res.status(409).json({
          success: false,
          message: "Registration status has already changed.",
        });
      }

      // Release reserved capacity when registration is rejected
      if (status === "REJECTED") {
        await eventsCollection.updateOne(
          {
            _id: new ObjectId(registration.eventId),
            registeredCount: { $gt: 0 },
          },
          {
            $inc: { registeredCount: -1 },
            $set: { updatedAt: new Date() },
          }
        );
      }

      return res.status(200).json({
        success: true,
        message: `Registration ${status.toLowerCase()} successfully.`,
      });
    } catch (error) {
      console.error("Update volunteer status error:", error);

      return res.status(500).json({
        success: false,
        message: "Failed to update registration.",
      });
    }
  }
);


// PATCH /api/organizer/volunteers/:id/complete

app.patch(
  "/api/organizer/volunteers/:id/complete",
  verifyToken,
  requireOrganizer,
  async (req: Request, res: Response) => {
    try {
      const { id } = req.params;
      const user = (req as any).user;

      // Validate registration ID
      if (typeof id !== "string" || !ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid registration ID.",
        });
      }

      // Find confirmed registration
      const registration = await registrationsCollection.findOne({
        _id: new ObjectId(id),
        status: "CONFIRMED",
      });

      if (!registration) {
        return res.status(404).json({
          success: false,
          message: "Confirmed registration not found.",
        });
      }

      // Validate event ID
      if (!ObjectId.isValid(registration.eventId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid event ID.",
        });
      }

      // Verify event ownership
      const event = await eventsCollection.findOne({
        _id: new ObjectId(registration.eventId),
        organizerId: user.id,
      });

      if (!event) {
        return res.status(403).json({
          success: false,
          message: "You cannot manage this registration.",
        });
      }

      // Event must have already taken place
      if (new Date(event.date) > new Date()) {
        return res.status(400).json({
          success: false,
          message: "You cannot complete participation before the event date.",
        });
      }

      // Update registration status
      const result = await registrationsCollection.updateOne(
        {
          _id: new ObjectId(id),
          status: "CONFIRMED",
        },
        {
          $set: {
            status: "COMPLETED",
            updatedAt: new Date(),
          },
        }
      );

      if (result.modifiedCount === 0) {
        return res.status(409).json({
          success: false,
          message: "Registration status has already changed.",
        });
      }

      return res.status(200).json({
        success: true,
        message: "Volunteer participation completed successfully.",
      });
    } catch (error) {
      console.error("Complete volunteer participation error:", error);

      return res.status(500).json({
        success: false,
        message: "Failed to complete volunteer participation.",
      });
    }
  }
);


// Volunteer Application API


// POST /api/volunteer-applications
app.post(
  "/api/volunteer-applications",
  verifyToken,
  requireUser,
  async (req: Request, res: Response) => {
    try {
      const authUser = (req as any).user;

      const userId = authUser.id;
      const email = authUser.email;

      const { phone, motivation, skills = [], availability = "" } = req.body;

      if (!email || !userId) {
        return res.status(401).json({
          success: false,
          message: "Invalid authentication information.",
        });
      }

      if (
        typeof phone !== "string" ||
        !phone.trim() ||
        typeof motivation !== "string" ||
        !motivation.trim()
      ) {
        return res.status(400).json({
          success: false,
          message: "Phone and motivation are required.",
        });
      }

      if (
        !Array.isArray(skills) ||
        skills.length > 20 ||
        !skills.every(
          (skill: unknown) =>
            typeof skill === "string" && skill.trim().length > 0
        )
      ) {
        return res.status(400).json({
          success: false,
          message: "Please provide a valid skills list.",
        });
      }

      if (
        typeof availability !== "string" ||
        availability.length > 100
      ) {
        return res.status(400).json({
          success: false,
          message: "Please provide a valid availability.",
        });
      }

      // Find Better Auth user by email
      const user = await usersCollection.findOne({
        email: email,
      });

      if (!user) {
        console.log("User not found:", {
          userId,
          email,
          collection: usersCollection.collectionName,
        });

        return res.status(404).json({
          success: false,
          message: "User account not found.",
        });
      }

      const existingApplication =
        await volunteerApplicationsCollection.findOne({ userId });

      if (existingApplication?.status === "PENDING") {
        return res.status(409).json({
          success: false,
          message: "You already have a pending application.",
        });
      }

      if (existingApplication?.status === "APPROVED") {
        return res.status(409).json({
          success: false,
          message: "You are already an approved volunteer.",
        });
      }

      const now = new Date();

      const applicationData: VolunteerApplicationDocument = {
        userId,
        name: String(user.name || ""),
        email: String(user.email || ""),
        phone: phone.trim(),
        motivation: motivation.trim(),
        skills: skills.map((skill: string) => skill.trim()),
        availability: availability.trim(),
        status: "PENDING",
        submittedAt: now,
        updatedAt: now,
      };

      if (existingApplication) {
        await volunteerApplicationsCollection.updateOne(
          { userId, status: "REJECTED" },
          {
            $set: applicationData,
            $unset: {
              reviewedAt: "",
              reviewedBy: "",
            },
          }
        );
      } else {
        await volunteerApplicationsCollection.insertOne(applicationData);
      }

      const application =
        await volunteerApplicationsCollection.findOne({ userId });

      return res.status(201).json({
        success: true,
        message: "Volunteer application submitted successfully.",
        application,
      });
    } catch (error) {
      console.error("Submit volunteer application error:", error);

      return res.status(500).json({
        success: false,
        message: "Failed to submit volunteer application.",
      });
    }
  }
);


// GET /api/volunteer-applications/my-application
app.get(
  "/api/volunteer-applications/my-application",
  verifyToken,
  async (req: Request, res: Response) => {
    try {
      const user = (req as any).user;

      if (!["USER", "VOLUNTEER"].includes(user?.role)) {
        return res.status(403).json({
          success: false,
          message: "Access denied.",
        });
      }

      const application =
        await volunteerApplicationsCollection.findOne({
          userId: user.id,
        });

      return res.status(200).json({
        success: true,
        application,
      });
    } catch (error) {
      console.error("Get volunteer application error:", error);

      return res.status(500).json({
        success: false,
        message: "Failed to fetch volunteer application.",
      });
    }
  }
);

// GET /api/organizer/volunteer-applications
app.get(
  "/api/organizer/volunteer-applications",
  verifyToken,
  requireOrganizer,
  async (_req: Request, res: Response) => {
    try {
      const applications =
        await volunteerApplicationsCollection
          .find({})
          .sort({ submittedAt: -1 })
          .toArray();

      return res.status(200).json({
        success: true,
        applications,
      });
    } catch (error) {
      console.error("Get applications error:", error);

      return res.status(500).json({
        success: false,
        message: "Failed to fetch volunteer applications.",
      });
    }
  }
);

// PATCH /api/organizer/volunteer-applications/:id/status
app.patch(
  "/api/organizer/volunteer-applications/:id",
  verifyToken,
  requireOrganizer,
  async (req: Request, res: Response) => {
    try {
      const { id } = req.params;
      const organizerId = (req as any).user.id;
      const { status } = req.body;

      if (typeof id !== "string" || !ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid application ID.",
        });
      }

      if (!["APPROVED", "REJECTED"].includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid application status.",
        });
      }

      const application =
        await volunteerApplicationsCollection.findOne({
          _id: new ObjectId(id),
        });

      if (!application) {
        return res.status(404).json({
          success: false,
          message: "Volunteer application not found.",
        });
      }

      if (application.status !== "PENDING") {
        return res.status(409).json({
          success: false,
          message: "This application has already been reviewed.",
        });
      }

      if (status === "APPROVED") {
        // Find user using the email saved with the application
        const user = await usersCollection.findOne({
          email: application.email,
        });

        if (!user) {
          return res.status(404).json({
            success: false,
            message: "Applicant user account not found.",
          });
        }

        // Update role only if the user is still a regular user
        if (user.role === "USER") {
          const userUpdate = await usersCollection.updateOne(
            {
              email: application.email,
              role: "USER",
            },
            {
              $set: {
                role: "VOLUNTEER",
                updatedAt: new Date(),
              },
            }
          );

          if (userUpdate.matchedCount === 0) {
            return res.status(409).json({
              success: false,
              message: "User role has already changed.",
            });
          }
        } else if (user.role !== "VOLUNTEER") {
          return res.status(409).json({
            success: false,
            message: "User is not eligible for volunteer approval.",
          });
        }

        // Revoke existing Better Auth sessions
        await sessionsCollection.deleteMany({
          userId: application.userId,
        });
      }

      const now = new Date();

      const result = await volunteerApplicationsCollection.updateOne(
        {
          _id: new ObjectId(id),
          status: "PENDING",
        },
        {
          $set: {
            status,
            reviewedAt: now,
            reviewedBy: organizerId,
            updatedAt: now,
          },
        }
      );

      if (result.modifiedCount === 0) {
        return res.status(409).json({
          success: false,
          message: "Application status has already changed.",
        });
      }

      return res.status(200).json({
        success: true,
        message:
          status === "APPROVED"
            ? "Volunteer approved successfully."
            : "Volunteer application rejected successfully.",
      });
    } catch (error) {
      console.error("Review volunteer application error:", error);

      return res.status(500).json({
        success: false,
        message: "Failed to review volunteer application.",
      });
    }
  }
);



app.get('/', (req: Request, res: Response) => {
  res.send('Server is running fine');
});

// Database Connection & Server Startup
async function startServer() {
  try {
    await client.connect();
    const db = client.db("community-volunteer-platform");

    eventsCollection = db.collection<EventDocument>("events");

    organizerProfilesCollection = db.collection<OrganizerProfile>("organizer_profiles");

    registrationsCollection = db.collection<RegistrationDocument>("registrations");

    volunteerApplicationsCollection = db.collection<VolunteerApplicationDocument>("volunteer_applications");

    usersCollection = db.collection("user");
    sessionsCollection = db.collection("session");

    await registrationsCollection.createIndex({ eventId: 1, volunteerId: 1 }, { unique: true });

    await volunteerApplicationsCollection.createIndex({ userId: 1 }, { unique: true });


    // One-time migration: initialize registeredCount for existing events

    // const counts = await registrationsCollection
    //   .aggregate([
    //     {
    //       $match: {
    //         status: {
    //           $in: ["PENDING", "CONFIRMED", "COMPLETED"],
    //         },
    //       },
    //     },
    //     {
    //       $group: {
    //         _id: "$eventId",
    //         count: { $sum: 1 },
    //       },
    //     },
    //   ])
    //   .toArray();

    // const countMap = new Map(
    //   counts.map((item) => [item._id, item.count])
    // );

    // const existingEvents = await eventsCollection.find({}).toArray();

    // for (const event of existingEvents) {
    //   await eventsCollection.updateOne(
    //     { _id: event._id },
    //     {
    //       $set: {
    //         registeredCount:
    //           countMap.get(event._id.toString()) ?? 0,
    //       },
    //     }
    //   );
    // }

    // console.log("Event registeredCount migration completed.");


    console.log("Pinged your deployment. You successfully connected to MongoDB!");

    app.listen(Number(PORT), () => {
      console.log(`Server running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Failed to connect to MongoDB", error);
    process.exit(1);
  }
}

startServer();



